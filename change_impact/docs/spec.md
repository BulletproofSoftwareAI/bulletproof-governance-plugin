# Change-impact gate: implementation spec

> [!warning] Revision 6 (2026-11-22): W5, the actual-change check (#1) and the wider catalogue (#6)
> The binding text is in **§20**, and it overrides earlier sections where they conflict.
> - #1: at the first HIGH-class point the gate fingerprints protected local targets; at every Stop it fingerprints them again, and a change with no covering ledger entry blocks Stop however it was made (§20.4-20.7).
> - #6: new HIGH families H-CLOUD-CLI, H-KUBECTL, H-HELM, H-TERRAFORM, H-WRANGLER, H-REDIS-FLUSH, H-MONGO-DROP, H-NPM-UNPUBLISH, H-VAULT-DELETE, H-GIT-PUSH-DELETE (§20.2).
> - L-2 gains one narrow exception: `change_impact_probe.py`, with a fixed argv table, is the only runtime file that may run a program (§20.3).
> - Overridden: §2.8 (git push), §5 residual risks (now §20.8), §7.1 (fast paths), §7.4 (denial line), §16 L-2 (probe module).

> [!warning] Revision 5 (2026-10-04): managed settings, uid guard, verified-run launcher
> The binding text is in **§19**, and it overrides every earlier section where they conflict.
> - Hooks are registered in root-owned managed settings, not `~/.claude/settings.json`.
> - The three gate commands are pinned exactly: a `case` uid-501 guard, `exec /usr/bin/env -i HOME PATH LANG` (nothing forwarded from the hook env, Revision 5.1), then the launcher. The launcher form and `LAUNCHER_SHA256` come from the V-7 remediation, and the installer refuses until the pin is filled.
> - Finding §19.2 (V-7 confirmed): `BASH_ENV`, exported functions and `SKIP_HEADLESS` in the hook env can bypass the `[ … ]` guard, the launcher and the Stop gate. R5-T3 removes the gate's process-env skip.
> - Overridden: §1, §1.1, §8.1, §11.2, §11.3, §13 rows 5/15/22, §16 H-4, T14, T15. A pycache subsection is pending T11.

> [!warning] Revision 4: CISO re-check conditions on Revision 3 (verdict APPROVE WITH CONDITIONS, 2026-10-04)
> The normative text is in **§16b**, with tests and mutants for each item. §16b overrides §16 and earlier sections where they conflict.
>
> | ID | Change | Sections changed |
> |---|---|---|
> | N-A (R4-NA) | Root never writes into agent-owned `$U`. Inputs are staged into the root-owned 0755 run dir `$R` (files 0644), and smoke runs from there. Test: a pre-planted symlink in `$U` is not followed. | §11.2 steps 3, 6, 10(d), 11; §16b R4-NA |
> | N-B (R4-NB) | `SAFEIO`: `O_CREAT\|O_EXCL\|O_NOFOLLOW` temp file, `fchown`/`fchmod`, `os.replace` via dir fds, post-rename `lstat` + byte compare, else restore. Live settings are read with `O_NOFOLLOW` + `fstat`. Applies to the installer and ctl (`--revert`, `--shadow`). | §11.2 steps 3, 7, 8; §11.3; §16b R4-NB |
> | N-C (R4-NC) | `build_settings_candidate.py` runs as alice only. The deep-equal validator is inline in the frozen installer, runs as root with `-I`, and imports only json/sys. | §11.2 step 5; §16b R4-NC (replaces M-C1) |
> | N-D (R4-ND) | Root re-hashes the commit, then each tree on the path, then the blob (OBJVERIFY). The operator runs `git fsck --no-dangling` first and checks the cited verdict files. The hand-off residual is stated. | §11.1 step C; §11.2 step 3; §16b R4-ND |
> | N-E (R4-NE) | TAMPER under `.claude/state` limited to `impact-ledgers/`, `change-impact-shadow/` and glob or variable tokens. TAMPER classes join replay with a 0-FP target. | §16b R4-NE (narrows §16 M-1); §9.2 note |
> | N-F (R4-NF) | Content cap applies only to script-shaped content; keywords match on word boundaries; stable target `cmd:local:unclassifiable-<class>`; deny names ctl `--status`/`--shadow`; SessionStart reports the 24 h count. | §16b R4-NF (amends §16 H-8) |
> | N-G (R4-NG) | `.py` files using the file-write APIs on trigger paths count as script-shaped. | §16b R4-NG (amends §16 H-5) |
> | N-H (R4-NH) | H-4 Python-API form uses exact or ancestor equality, never substring. | §16b R4-NH (amends §16 H-4) |
> | N-I | Smoke 10(d) runs from the root-owned `$R` copy. §11.5 adds a fallback sentinel-write command for when ctl is missing. | §11.2 step 10(d); §11.5 step 7 |
> | Gemini H-1 (R4-H1) | Static test that every smoke, build, git and latency invocation uses `/usr/bin/sudo -u alice /usr/bin/env -i … /usr/bin/python3 -I`. Mutant M-H1. | §16b R4-H1 |
> | Gemini A-1 (R4-A1) | Binding rule plus `test_emergency_docs.py`: emergency commands use only root-owned paths, parse cleanly, and need no Claude. Mutant M-A1. | §16b R4-A1 |
> | (consequence) R4-H3 | Test mode = not running from the installed governance dir. Needed because `$R` is root-owned. | §16b R4-H3 (supersedes the §16 H-3 test-mode rule) |

> [!warning] Revision 3: CISO conditions (verdict APPROVE WITH CONDITIONS, 2026-10-04)
> §16 holds the normative text for each item, with its tests and mutants. Where §16 conflicts with an earlier section, §16 wins.
>
> | ID | Change | Sections changed |
> |---|---|---|
> | C-1 | Root-owned control script `/usr/local/governance-lib/change-impact-ctl.sh` (`--status`, `--shadow`, `--live`, `--revert`). The installer is frozen into a root path and its hash checked against `REVIEWED_COMMIT`. Inputs are extracted from that commit, not the working tree. | §1 files, §11.0–11.3, §11.5, §12, §13 rows 23–24, §15 T15/T17 |
> | C-2 | Hardened root-script header; absolute binaries; `python3 -I` only, with no `python3 -` heredoc | §11.0, §16 C-2, `test_root_scripts.py` |
> | H-1 | Smoke and VERIFY run as alice via `sudo -u alice env -i … python3 -I` | §11.2 steps 6 and 10, §11.4 |
> | H-2 | Root mktemp staging; refuse symlinks and non-regular files; validate staged copies; mktemp + `mv -f` install; `chown -h`; print sha256 of each staged file | §11.2 steps 2–8 |
> | H-3 | `-I` in all hook commands; home from `pwd`; trust settings and sentinel only if root-owned; test mode only for a non-root gate file | §1.1, §8.1 (note), §16 H-3 |
> | H-4 | Moving or removing `~/.claude`, settings or the governance dir → TAMPER (not coverable); `disableAllHooks` rule; V-6 → carried_forward | §2.3 (note), §12, §13 row 22, §16 H-4, §17 |
> | H-5 | Bash catalogue applied to script-shaped Write/Edit content and script-target data heredocs (`S:*`); included in replay | §2.4/2.5 (notes), §9.2 (note), §16 H-5 |
> | H-6 | Evidence paired to its verify command by tool_use_id; evidence must not appear in any tool input; trivial verify commands rejected | §7.3 (note), §16 H-6, §15 T18 |
> | H-7 | Transcripts streamed up to 256 MiB; unverifiable → block once, with a ledger-stamped loop guard | §7.1/7.3 (notes), §16 H-7 |
> | H-8 | Linear regexes, a tokeniser that never raises, size caps, keyword fail-closed, fuzz test | §1.2/2.5/2.6 (notes), §16 H-8 |
> | M-1 | Glob or variable `.claude/` tokens → TAMPER; O_NOFOLLOW and owner-checked I/O; SessionStart denial cross-check | §3.1/7.4 (notes), §16 M-1 |
> | M-2 | Classify both normpath and realpath; scratch exemption by realpath only | §2.3 (note), §16 M-2 |
> | M-3 | Genuine-text exclusions; quote must be newer than the dependent; AskUserQuestion answers only | §7.3 (note), §16 M-3 |
> | M-4 | New MCP verbs; no-verb INFRA tool → BROAD; command-like MCP args go through the Bash catalogue | §2.4 (note), §16 M-4 |
> | M-5 | carried_forward requires a `- [ ]` line naming the dependent; listed at SessionStart until ticked | §3.3/7.4 (notes), §16 M-5, §17 |
> | M-6 | `last_stop_check` stamp; SessionStart flags later changes | §7.4 (note), §16 M-6 |
> | M-7 | Secret masking in every human-facing output; replay dir 0700 | §4/6.2/7.2/9 (notes), §16 M-7 |
> | L-1 | Search-type check on every entry, including abandonment; abandonment cross-checked with shadow rows | §4 (note), §16 L-1 |
> | L-2 | AST static scan plus runtime import probe | §1 (note), §16 L-2 |
> | L-3 | Sentinel parent dir must be root-owned and not group/world-writable | §8.1 (note), §16 H-3/L-3 |
> | A-1 | Emergency step 1 optional; every step runnable in Terminal without Claude | §11.5 |
> | N-1/N-2 | curl attached forms (`-d @file` is residual); MCP restart/reboot/deploy (subsumed by M-4) | §5 (note), §16 N-1 |
>
> Also corrected: the T18 live proof uses `shasum` rather than `cat`, so H-6 does not reject it.

> [!note] Revision 2 (2026-10-04): spec-alignment DRIFT corrections and orchestrator decisions
> - **D1** §2.4: MCP verb detection now skips leading namespace tokens and classifies by the *first verb token*, with read verbs taking precedence. Test vectors added: `DNS_updateDNSRecordsV1` (HIGH), `n8n_update_partial_workflow` (HIGH), `VPS_getVirtualMachinesV1` (not HIGH).
> - **D2** §2.6 H-HTTP rule (c): the status regex now applies only to request-body arguments and never to GET/HEAD. Negative control `curl -X GET …?status=archived` added.
> - **D3** §2.3/§2.6: new **H-CONFIG-MVRM**. `mv`, `rm`, `unlink`, `truncate`, `git rm`, `git mv` and `>` truncation of B-FILE-CONFIG paths are HIGH. Plain edits stay BROAD.
> - **D4** §2.2: `~user/` expansion, and `~`/`$HOME` resolved against the remote user inside ssh payloads.
> - **SessionStart mode** `--session-start`: lists open ledger items across all sessions (§7.4). Added to registration, install/revert, tests and §13.
> - **A1** compose `up --remove-orphans|--force-recreate|-V|--renew-anon-volumes` and `compose rm` are HIGH. Plain `up` stays BROAD, with a promotion criterion.
> - **A2** new **H-SERVICE**, **H-PM2** and **H-KILL-DAEMON** triggers.
> - **A3** code-level HTTP added to residual risk (§5), plus BROAD **B-CODE-HTTP**.
> - **O2** per-trigger "where to look for dependents" hints in the deny message (§6.2).
> - **O3** CronCreate/CronDelete/RemoteTrigger/ScheduleWakeup are BROAD; the PreToolUse matcher is extended.
> - The deny template repeats `--target` per uncovered target.
> - Q1: accept the friction (§13 row 4). Q3: §13 row 6 is carried_forward to the multi-runtime plan.
> - §14 and §15 updated.
> - **Addendum (orchestrator decision):** `service x restart` moved to BROAD (B-SYSTEMD-SVC), consistent with `systemctl restart`, under one shared promotion criterion (§2.7). `service x stop` stays HIGH, like `systemctl stop`. Vectors, mutants M-L19/M-L20, §5 and own-ledger row 21 updated.

**Tier:** STANDARD (conductor). **BRD:** the operator's tracker, REQ-001 to REQ-017 (not shipped). The Phase-1 codebase analysis of the original host is not shipped either.

## 0. Why this exists

A containment change comments out one SSH key in `~alice/.ssh/authorized_keys`. Nobody plans for what depends on that key, and the services that use it stop working without any error being raised. The breakage is found days later.

The rule: a change that disables, revokes, moves, renames, archives or reconfigures something must carry a downstream-impact ledger, and nothing may be left silently broken. The rule is enforced by a hook, because advisory rules have been ignored. Enforcement starts on install day for HIGH-confidence triggers. BROAD triggers are only shadow-logged.

## 1. Components and files

All source lives in `/Users/alice/Code/plugins/governance-plugin/change_impact/`. The install script copies the runtime files to `/Users/alice/.claude/scripts/governance/` as root:wheel 644.

| File (source dir) | Installed? | Purpose |
|---|---|---|
| `change_impact_classifier.py` | yes | Pure library. `classify(payload) -> list[Hit]`. No I/O apart from `os.path` normalisation. Holds the trigger catalogue as module-level data structures, so the mutation harness can patch them. |
| `impact_ledger.py` | yes | Importable library (schema, validation, atomic I/O, locking, coverage, pruning) **and** the CLI (`add`, `update`, `list`, `close`, `check`, `repair`). |
| `change_impact_gate.py` | yes | The hook. Three modes: `--pre` (PreToolUse), `--stop` (Stop) and `--session-start` (SessionStart, §7.4). |
| `shadow_replay.py` | no | Replays the last 30 days of transcripts through the classifier and writes the false-positive (FP) report. |
| `build_settings_candidate.py` | staged only | Builds the candidate settings by adding exactly 3 hook entries (PreToolUse, Stop, SessionStart, each `/usr/bin/python3 -I …`) and 1 env key. Idempotent. **Revision 3:** the installer runs it as root, from the reviewed commit, against a staged copy of the live settings (§11.2 step 5). |
| `smoke.py` (Revision 3) | staged only | The §11.4 smoke runner. Always run as alice with `env -i` (H-1). |
| `tests/test_root_scripts.py` (Revision 3) | no | Static checks of the two root scripts (§11.0, C-2). |
| `tests/test_fuzz.py` (Revision 3) | no | Classifier fuzzing (§16 H-8). |
| `tests/test_safeio.py`, `tests/test_objverify.py`, `tests/test_emergency_docs.py` (Revision 4) | no | R4-NB, R4-ND and R4-A1 (§16b). |
| `tests/test_classifier.py` | no | Table-driven positive and negative controls for every trigger, plus target extraction. |
| `tests/test_ledger.py` | no | Schema, validation, I/O, CLI. |
| `tests/test_gate_pre.py` | no | Gate run as a subprocess: deny, deadlock, modes, fail-open, tamper. |
| `tests/test_gate_stop.py` | no | Stop gate against synthetic transcripts. |
| `tests/test_gate_session_start.py` | no | The cross-session open-item listing (§7.4). |
| `tests/test_py39.py` | no | Compiles under `/usr/bin/python3`, checks the `__future__` import, scans for forbidden imports. |
| `tests/test_perf.py` | no | Latency budgets. |
| `tests/test_mutation_vacuity.py` | no | Survival and necessity proofs. |
| `tests/test_build_settings_candidate.py` | no | Idempotency, plus a check that the candidate changes only our entries. |
| `tests/fixtures/ask_user_question_result.json` | no | A real AskUserQuestion `tool_result` shape (V-3), with the text masked. |
| `tests/run_all.sh` | no | Runs every test under `/usr/bin/python3`. Exits non-zero on any failure. |
| `/Users/alice/Code/plugins/governance-plugin/scripts/install-change-impact-gate.sh` | frozen root copy | **Revision 3:** the installer, with modes `<REVIEWED_COMMIT>` (root) and `--check` (user). It is run only from its root-owned frozen copy (§11.1). |
| `/Users/alice/Code/plugins/governance-plugin/scripts/change-impact-ctl.sh` (Revision 3) | yes → `/usr/local/governance-lib/change-impact-ctl.sh` (755) | Control script: `--status`, `--shadow`, `--live`, `--revert` (§11.3). |

**Shared modules imported at runtime:** `stop_chain.py` and `text_masking.py`, both already installed in the governance dir. The gate does `sys.path.insert(0, dirname(abspath(__file__)))` and then appends `/Users/alice/.claude/scripts/governance`, so it also runs from the source dir under test. Each import is wrapped in try/except:

- If `text_masking` is missing, use a local fallback regex (`'[^']*'|"[^"]*"`). Do not fail open here, because masking feeds the classifier (same reasoning as `destructive_action_guard.py:405-424`).
- If `stop_chain` is missing, the Stop mode passes (fail open, `dead_end_gate.py:363-369`).
- If `change_impact_classifier` or `impact_ledger` is missing, `--pre` allows and `--stop` passes. Both write an `internal_error` shadow row and a line to stderr.

**Python constraints (REQ-016):** every file starts with `from __future__ import annotations`. Stdlib only. Nothing newer than Python 3.9: no `match`, no runtime `X | Y`, no `zip(strict=)`, no parenthesised context managers. Use `typing.List/Dict/Optional` where an alias is evaluated at runtime. `dataclasses` is allowed.

Forbidden imports in the gate, the classifier and the ledger: `urllib`, `http`, `socket`, `ssl`, `subprocess`, `requests`, `asyncio`. `test_py39.py` enforces this list (REQ-017: no network, no LLM).

### 1.1 settings.json entries (exact)

Add to `env`:
```json
"CHANGE_IMPACT_GATE_MODE": "live"
```

Add to `hooks.PreToolUse`, inserted immediately **after** the `destructive_action_guard.py` block (`settings.json:29-38`):
```json
{
  "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|CronCreate|CronDelete|RemoteTrigger|ScheduleWakeup|mcp__.*",
  "hooks": [
    {
      "type": "command",
      "command": "/usr/bin/python3 -I /Users/alice/.claude/scripts/governance/change_impact_gate.py --pre",
      "timeout": 10
    }
  ]
}
```

Add to `hooks.Stop`, inserted immediately **after** the `dead_end_gate.py` block:
```json
{
  "matcher": "",
  "hooks": [
    {
      "type": "command",
      "command": "/usr/bin/python3 -I /Users/alice/.claude/scripts/governance/change_impact_gate.py --stop",
      "timeout": 30
    }
  ]
}
```

Add to `hooks.SessionStart`, inserted after the `session-warm-start.sh` block (Revision 2):
```json
{
  "matcher": "",
  "hooks": [
    {
      "type": "command",
      "command": "/usr/bin/python3 -I /Users/alice/.claude/scripts/governance/change_impact_gate.py --session-start",
      "timeout": 10
    }
  ]
}
```

- **Not registered on SubagentStop.** A subagent's planned dependents roll up to the root session's ledger (§3.4), so the parent's Stop gate catches them. Conductor subagents are therefore not stalled mid-dispatch.
- **Narrow matcher, not `""`.** With `""`, Read/Grep/Glob would each pay the roughly 19 ms process spawn. The gate also returns in O(1) for any other tool name, in case it is ever registered with a broader matcher.

### 1.2 Output contract

> Revision 3: §16 H-8 replaces "fail open" for classifier exceptions and oversize input when a HIGH keyword is present. That case is now fail-closed with `H-UNCLASSIFIABLE`, and it is coverable. §16 L-2 replaces the forbidden-import list in §1 with an AST scan.

- **PreToolUse deny:** `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":<text>}}` on stdout, exit 0. Never `"ask"`: it is auto-approved in the operator's permission mode (`destructive_action_guard.py:30-39`).
- **PreToolUse pass:** print nothing and exit 0. **Never emit `"allow"`.** An explicit allow skips Claude Code's own permission prompts, which would make this gate *weaken* existing protection.
- **Stop block:** `{"decision":"block","reason":<text>}`.
- **Stop pass:** `{}`.
- **SessionStart:** `{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":<text>}}` when open items exist; nothing otherwise. This is the same shape as the date hook at `settings.json:242`.
- **Internal error, any mode:** exit 0 with no output (Stop prints `{}`). Write one line to stderr, `change_impact_gate: <ExcClass>: <msg>`, and write an `internal_error` shadow row. The whole `main()` is wrapped in `try/except Exception`.

## 2. Classifier (REQ-001, REQ-002, REQ-003)

### 2.1 Data model

```python
@dataclass
class Hit:
    level: str          # "high" | "broad" | "tamper"
    trigger_id: str     # e.g. "H-LAUNCHCTL"
    label: str          # human text, e.g. "launchctl bootout/unload/disable"
    targets: List[str]  # canonical target strings, >=1
```
`classify(tool_name: str, tool_input: dict, cwd: str) -> List[Hit]`.

The gate treats the call as:
- **TAMPER** if any hit has level `tamper`;
- otherwise **HIGH** if any hit is `high`;
- otherwise **BROAD** if any hit is `broad`;
- otherwise no trigger.

### 2.2 Canonical target strings

Every target has the form `<kind>:<host>:<object>`. Split on the **first two** colons only, so the object may itself contain `:`.

- **kind** is one of: `file`, `launchd`, `systemd`, `cron`, `docker`, `compose`, `firewall`, `account`, `http`, `mcp`, `netbird`, `keychain`, `pm2`, `process`, `tool`, `cmd`.
- **host** is `local`, a fleet alias, or a lower-cased hostname, matching `^[a-z0-9._-]+$`. In URL hosts the port is joined with `_` (`localhost_8710`).
- The whole string is lower-cased before it is stored or compared.

| Trigger family | Target |
|---|---|
| File write (any tool) | `file:<host>:<absolute normalised path>`. Home expansion follows the **home-resolution rule** below. Local relative paths resolve against payload `cwd`. `os.path.normpath`; symlinks are not resolved. |
| launchctl | `launchd:<host>:<label>`. The label comes from `gui/<uid>/<label>`, `user/<uid>/<label>`, `system/<label>`, a `.plist` path's basename without `.plist`, or a bare label argument. |
| systemctl | `systemd:<host>:<unit>`. `.service` is appended if the unit has no suffix. One target per unit argument. |
| crontab | `cron:<host>:<user>` (`-u` value, else `self`) |
| docker | `docker:<host>:<container>`, one per name argument |
| compose | `compose:<host>:<project>`. Uses `-p NAME`, else the basename of the dirname of `-f FILE`, else `basename(cwd)` (local) or `unknown` (remote). |
| firewall | `firewall:<host>:<tool>`, where tool ∈ {csf, iptables, ip6tables, nft, ipset, fail2ban, ufw} |
| account | `account:<host>:<username>` (`/Users/NAME` from a dscl path, the `-u`/`-addUser`/`-deleteUser` value, or the last non-option argument) |
| http | `http:<host_port>:<METHOD> <path>`, with the query string stripped. If no URL can be parsed: `http:unknown:<METHOD> <sha12>`. |
| netbird | `netbird:<host>:<subcommand>` |
| service (SysV `service x stop`) | `systemd:<host>:<name>.service`, the same kind as systemctl so one ledger pattern covers both |
| pm2 | `pm2:<host>:<process name or id or "all">` |
| kill of a daemon | `process:<host>:<daemon name>` |
| Claude scheduling tools (BROAD only) | `tool:local:<ToolName>:<sha12 of input>` |
| keychain | `keychain:local:<-s or -l value, else sha12>` |
| mcp | `mcp:<server>:<tool>:<id>`. id is the first str/int value among the input keys `virtualMachineId, vmId, id, workflowId, domain, domainName, containerId, container, zoneId, projectId, project, repo, name`, else sha12 of `json.dumps(input, sort_keys=True)`. |
| Unparsable trigger | `cmd:<host>:<trigger_id>:<sha12>`, where sha12 is the first 12 hex digits of sha256 of the whitespace-collapsed command |

**Home-resolution rule (Revision 2, D4).** This is applied to every path token before classification, so targets are canonical and match ledger patterns.

- **Local** (host `local`): `~`, `~/`, `$HOME` and `${HOME}` become `Path.home()` (`/Users/alice`). `~<user>/` becomes `/Users/<user>`; for example, `~alice/.ssh/authorized_keys` becomes `/Users/alice/.ssh/authorized_keys`. Exception: `~root` becomes `/var/root`.
- **Remote** (inside an ssh payload, host ≠ `local`):
  - **Remote user:** the `user@` prefix of the destination. Without one, use the alias default user: `srv1 srv2 srv3 srv4 srv4m` → `root`, `workstation-2` → `alice`, IP aliases follow their alias. An unknown host has an unknown user.
  - **`~`, `$HOME`, `${HOME}`:** resolve to the remote user's home from this table:

    | User | Home on the Linux fleet (srv1/srv2/srv3/srv4/srv4m) | Home on a macOS workstation (workstation-2) |
    |---|---|---|
    | root | `/root` | `/var/root` |
    | svcbot | `/opt/svcbot` | n/a |
    | alice | n/a | `/Users/alice` |

  - **`~<user>/`:** resolve with the same table for that user.
  - **Unknown user or home:** leave the token literal: `~<user>` for an explicit user, or `~` when the destination user is itself unknown (for example an unknown host with no `user@`). Examples: `file:srv4:~deploy/.ssh/authorized_keys`, `file:unknownhost:~/.env`. The class regexes use `(^|/)`, so they still match. The literal is stable, so a ledger pattern written from the deny message matches it.
- **Remote relative paths** stay relative (the remote cwd is unknown), are prefixed `./`, and are still classified by basename rules (`(^|/)` anchors).

**Host attribution (Bash):** find every `ssh`, `scp`, `rsync` and `sftp` invocation in the scan text (§2.5). For a match at position *p*, host is the destination of the last ssh invocation starting before *p*. If there is none, host is `local`.

- **Destination parse:** shlex-split the rest of the quote-aware segment after `ssh`. Skip options; these options consume an argument: `-b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w`. The first remaining token is the destination. Strip `user@`.
- **scp/rsync:** a token shaped `[user@]host:path` gives the host. The destination is the last such token.
- **Alias map:** `203.0.113.11→srv1`, `hosting.example.com→srv1`, `203.0.113.12→srv2`, `203.0.113.13→srv3`, `203.0.113.14→srv4`, `ops.example.com→srv4`, `workstation-2.local→workstation-2`, `100.64.x.y→mesh-100.64.x.y`. Aliases `srv1 srv2 srv3 srv4 srv4m workstation-2` are kept as written. Any other host is lower-cased as is. These hosts are the synthetic example estate (`change_impact/estate.example.json`, the classifier's built-in defaults); an operator's own `estate.json` replaces them (docs/CONFIGURATION.md), including which hosts are macOS workstations (`workstation_hosts`).

### 2.3 Path classes: protected, scratch, and the ledger dir

> Revision 3:
> - TAMPER is extended by §16 H-4 (moving or removing `~/.claude`, its settings or the governance dir; `disableAllHooks`) and by §16 M-1 (glob or variable `.claude/` tokens). Neither is ledger-coverable.
> - Every local path is classified as both normpath and realpath, and the scratch exemption is by realpath only (§16 M-2).
> - Home expansion uses `pwd`, not `$HOME` (§16 H-3).

The patterns below are matched against the normalised absolute path with `re.search`. Tests and the deny message use the trigger IDs.

| ID | Level | Regex (on the normalised path) |
|---|---|---|
| H-FILE-SSH | high | `(^|/)\.ssh/(authorized_keys2?|config|rc)$` · `(^|/)\.ssh/config\.d/` · `^/etc/ssh/(sshd_config|ssh_config)$` · `^/etc/ssh/(sshd|ssh)_config\.d/` |
| H-FILE-CLAUDECFG | high | `(^|/)\.claude/settings(\.local)?\.json$` · `(^|/)\.claude/hooks/` · `(^|/)hooks/hooks\.json$` · `(^|/)\.claude/scripts/governance/` · `^/usr/local/governance-lib/` |
| H-FILE-LAUNCHD | high | `(^|/)Library/Launch(Agents|Daemons)/[^/]+\.plist$` |
| H-FILE-SYSTEMD | high | `^/(etc|lib|usr/lib)/systemd/` · `(^|/)\.config/systemd/` |
| H-FILE-CRON | high | `^/etc/crontab$` · `^/etc/cron\.(d|hourly|daily|weekly|monthly)/` · `^/var/spool/cron/` · `^/usr/lib/cron/tabs/` |
| H-FILE-DOTENV | high | `(^|/)\.env(\.[A-Za-z0-9_-]+)?$`, **excluding** `\.env\.(example|sample|template|dist|defaults)$` |
| H-FILE-FIREWALL | high | `^/etc/(csf|fail2ban|iptables|ufw|nftables\.d)/` · `^/etc/nftables\.conf$` |
| H-FILE-CRED | high | `(^|/)\.ssh/id_[^/]+$` · `\.(pem|key|p12|pfx|jks|keystore)$` · `(^|/)\.(netrc|pgpass|npmrc|pypirc)$` · `(^|/)\.aws/(credentials|config)$` · `(^|/)\.kube/config$` · `(^|/)\.docker/config\.json$` · `(^|/)credentials(\.json)?$` · `(^|/)\.config/gcloud/` |
| H-FILE-SYSTEM | high | `^/etc/(sudoers|sudoers\.d/.*|pam\.d/.*|passwd|shadow|group|hosts)$` · `^/usr/local/libexec/` |
| B-FILE-CONFIG | broad | `(^|/)\.(zshrc|zprofile|bashrc|bash_profile|profile|gitconfig)$` · `(^|/)\.git/config$` · `(^|/)docker-compose[^/]*\.ya?ml$` · `(^|/)compose\.ya?ml$` · `(^|/)\.mcp\.json$` · `(^|/)\.claude\.json$` · `claude_desktop_config\.json$` · `^/etc/` (not otherwise matched) · `(^|/)\.config/[^/]+/.*\.(toml|ya?ml|json|ini|conf)$` · `(^|/)(nginx|caddy|Caddyfile)` · `\.plist$` (outside LaunchAgents/Daemons) |
| H-CONFIG-MVRM | high | A **B-FILE-CONFIG path** (as defined above) that is the target of a *move/remove/truncate* verb: `mv` (source or destination), `rm`, `unlink`, `truncate`, `git rm`, `git mv`, or a single-`>` truncating redirect. `>>` appends do not count. Only reachable through Bash `path_write_hits`/`protected_redirect`. **Edit/Write/MultiEdit to these paths stay B-FILE-CONFIG (BROAD).** Covers REQ-001 "mv/rm of config". |
| TAMPER | tamper | `(^|/)\.claude/state/(impact-ledgers|change-impact-shadow)(/|$)` |

**Scratch exemption.** This check runs **before** every class above except TAMPER. A path is exempt if it starts with `/private/tmp/`, `/tmp/` or `/var/folders/` (or `/private/var/folders/`), or contains any of `/scratchpad/`, `/node_modules/`, `/dist/`, `/build/`, `/.next/`, `/__pycache__/`, `/coverage/`, `/fixtures/`, `/__fixtures__/`, `/testdata/`. An exempt path is never a trigger. A scratch copy of `authorized_keys` is not the live file.

### 2.4 Non-Bash tools

> Revision 3:
> - Write/Edit/MultiEdit/NotebookEdit **content** is scanned when script-shaped (§16 H-5).
> - MCP verbs are extended, no-verb INFRA tools become BROAD, and `command`/`cmd`/`script`/`code` arguments go through the Bash catalogue (§16 M-4).

- **Edit / Write / MultiEdit:** take `tool_input.file_path`; NotebookEdit uses `notebook_path`. Normalise it, then evaluate in this order: TAMPER → scratch exemption → H-FILE-* → B-FILE-CONFIG → none. Content is never scanned. Only the path is.
- **mcp__ tools (Revision 2, D1):**

  **Tokenisation.** The name is `mcp__<server>__<tool>`; server = `parts[1]` and tool = `"__".join(parts[2:])`. Tokenise the tool name as follows:
  1. Insert `_` at both camelCase boundaries, `(?<=[a-z0-9])(?=[A-Z])` and `(?<=[A-Z])(?=[A-Z][a-z])`.
  2. Split on `[_\-\s]+` and lower-case.
  3. Drop a trailing token matching `^v\d+$`.

  Results: `DNS_updateDNSRecordsV1` → `[dns, update, dns, records]`; `n8n_update_partial_workflow` → `[n8n, update, partial, workflow]`; `VPS_getVirtualMachinesV1` → `[vps, get, virtual, machines]`.

  **Verb sets:**
  - READ_VERBS = `get list search read fetch describe query show find check status recall view inspect count lookup preview validate`
  - HIGH_VERBS = `delete remove revoke disable deactivate archive stop pause terminate suspend reset restore recreate uninstall detach unlink rename move transfer sync update patch set edit change modify replace configure`
  - BROAD_VERBS = `create add activate start install attach enable`

  **Verb selection.** The **verb** is the first token, scanning left to right, that is in READ_VERBS ∪ HIGH_VERBS ∪ BROAD_VERBS. Every token before it counts as namespace or server noise (`dns`, `vps`, `n8n`, `bulk`, …) and is skipped. If no token is a verb, the call is not a trigger. **Read precedence:** the selected verb is the only one that counts. If it is a read verb, the call is not a trigger, even when a later token is a mutating word (for example `get_deleted_items` → `get` → not a trigger).

  **Classification:**
  1. **Excluded servers** (substring match on the lower-cased server; never a trigger): `claude-memory`, `bulletproof-memory`, `claude_ai_memory`, `obsidian`, `playwright`, `firecrawl`, `context7`, `claude_ai_claude_docs`, `claude_ai_elevenlabs`, `askuserquestion`. memory_forget and similar tools stay with `destructive_action_guard`.
  2. Verb ∈ READ_VERBS, or no verb → not a trigger.
  3. **INFRA servers** (substring): `hostinger`, `n8n`, `docker`, `netbird`, `cloudflare`, `supabase`, `coolify`, `portainer`, `proxmox`, `aws`, `gcp`, `vercel`, `wazuh`, `tailscale`, `github`.
  4. **HIGH (H-MCP-INFRA):** an INFRA server **and** verb ∈ HIGH_VERBS.
     - **GitHub override:** for a server containing `github`, only verbs `{delete, archive, transfer, rename}` are HIGH. The other HIGH_VERBS become BROAD, so issue and PR edits are not denied.
  5. **BROAD (B-MCP-MUTATE):** any remaining non-excluded server with verb ∈ HIGH_VERBS ∪ BROAD_VERBS.

  **Mandatory test vectors** (`test_classifier.py`):

  | Tool name | Expected |
  |---|---|
  | `mcp__hostinger-mcp__DNS_updateDNSRecordsV1` | HIGH (verb `update`) |
  | `mcp__n8n-mcp__n8n_update_partial_workflow` | HIGH (verb `update`) |
  | `mcp__hostinger-mcp__VPS_getVirtualMachinesV1` | **not** HIGH (verb `get`) |
  | `mcp__hostinger-mcp__VPS_stopVirtualMachineV1` | HIGH |
  | `mcp__hostinger-mcp__VPS_deactivateFirewallV1` | HIGH |
  | `mcp__hostinger-mcp__VPS_syncFirewallV1` | HIGH |
  | `mcp__hostinger-mcp__VPS_createSnapshotV1` | BROAD |
  | `mcp__github__update_issue` | BROAD |
  | `mcp__github__delete_repository` | HIGH |
  | `mcp__claude-memory__memory_store` | none (excluded) |
  | `mcp__bulletproof-memory__memory_store` | none (excluded) |
  | `mcp__obsidian__append_content` | none (excluded) |
  | `mcp__x__get_deleted_items` | none (read precedence) |

- **Claude Code scheduling tools (Revision 2, O3):** `CronCreate`, `CronDelete`, `RemoteTrigger` and `ScheduleWakeup` are always **B-SCHED-TOOL** (BROAD), with target `tool:local:<ToolName>:<sha12(json input)>`. Never HIGH.
- **Any other tool name:** return `[]` before doing anything else (O(1)).

### 2.5 Bash algorithm (exact order)

> Revision 3:
> - Step 0 is a size cap plus keyword fail-closed (§16 H-8).
> - Every `(?:-\S+{SEP})*` in §2.6 is implemented as the linear `(?:{OPT}{SEP}){0,12}`, and unbounded gaps as `{0,400}?` (§16 H-8).
> - Data-heredoc bodies with a script-shaped target are scanned (§16 H-5).
> - Attached curl forms are recognised (§16 N-1).

```
c = command.replace("\\\n", " ")
1. if not c.strip(): return []
2. if is_standalone_ledger_cli(c): return []                       # deadlock guard, §6.3
3. if re.search(r"impact[-_]ledgers?|change-impact-shadow", c) and not all_segments_read_only(c):
       return [Hit("tamper","TAMPER", "...", ["cmd:local:tamper:"+sha12(c)])]
4. s = build_scan_text(c)          # data-heredoc bodies masked; quotes masked inside DATA_HEAD segments
5. if all_segments_read_only(s) and not protected_redirect(s, cwd): return []
6. hits = high_family_hits(s, cwd) + path_write_hits(s, cwd)
7. drop any hit whose quote-unaware segment contains (?<!\S)(--help|--version|--dry-run)(?!\S)
8. if hits: return hits
9. return broad_hits(s, cwd)
```

**`build_scan_text`:**
- **Data heredocs.** For every heredoc opener `<<-?\s*['"]?(\w+)['"]?` whose owning segment head is one of `cat`, `tee`, `echo`, `printf`, replace the body (the lines up to the terminator line) with an empty line. Heredocs owned by any other head (`bash`, `sh`, `zsh`, `ssh`, `python*`, `node`, `ruby`, `perl`, `psql`, `mysql`, `sudo`) are code and stay scanned.
- **DATA_HEAD segments.** Split quote-aware on unquoted `||`, `&&`, `|`, `;` and newline. Where the head is `echo`, `printf`, `git <SAFE_GIT_SUBCOMMANDS>` (`destructive_action_guard.py:362-365`), `gh pr|issue create|comment|edit` or `memory`, replace each quoted span with `'Q'` using `text_masking.mask_shell_quotes`.
- **Everything else** (ssh payloads, `bash -c`, `python -c`) is kept verbatim, so triggers inside them are seen. This matches the destructive guard's raw-text approach.

**`all_segments_read_only`:** same logic as `destructive_action_guard.command_is_read_only` (`:455-466`) with the same `READ_ONLY_HEADS`, plus these heads: `pwd id whoami hostname uname ps df du env-free ls stat find`. `find` counts as read-only only if it has none of `-delete`, `-exec`, `-execdir`, `-ok`. Any `$(…)` or backtick outside single quotes disqualifies the command.

**`protected_redirect`:** matches `(?<![0-9&])>>?\s*['"]?([^\s'";|&<>()]+)`. If the redirect target, after resolution, hits an H-FILE class and is not scratch, the result is an H-FILE hit with target `file:<host>:<path>`. (Revision 2, D3) A single `>` (truncating) redirect to a B-FILE-CONFIG path gives an **H-CONFIG-MVRM** hit; `>>` to such a path gives B-FILE-CONFIG (BROAD). `2>/dev/null` and `&>` to scratch never match.

**`SEP = r"[\s'\",\[\]]+"`** is used between a tool name and its verb in every Bash regex below. It lets `subprocess.run(['launchctl','bootout',…])` match.

### 2.6 HIGH catalogue: Bash (REQ-001)

Every regex runs on the scan text `s`. The flag is `re.IGNORECASE` only where marked (i). At least two positive and two negative controls per ID are mandatory test cases (REQ-011). The table lists the minimum set.

| ID | Detection | Positive controls (must be HIGH) | Negative controls (must not be HIGH) |
|---|---|---|---|
| H-LAUNCHCTL | `\blaunchctl{SEP}(?:-\S+{SEP})*(bootout|unload|disable|remove|kill)\b` | `launchctl bootout gui/501/com.alice.memory-digest` → `launchd:local:com.alice.memory-digest`; `ssh workstation-2 'launchctl unload -w ~/Library/LaunchAgents/com.x.plist'` → `launchd:workstation-2:com.x`; `sudo launchctl disable system/com.openssh.sshd` | `launchctl list`; `launchctl print gui/501/com.x`; `git commit -m "launchctl bootout fix"`; `launchctl bootout --help` |
| H-SYSTEMCTL | `\bsystemctl{SEP}(?:--?\S+{SEP})*(stop|disable|mask|kill|isolate)\b` | `ssh srv4 systemctl stop fail2ban` → `systemd:srv4:fail2ban.service`; `ssh root@203.0.113.14 "systemctl disable --now nginx.service"` → `systemd:srv4:nginx.service` | `systemctl status nginx`; `ssh srv4 systemctl is-active x`; `journalctl -u nginx` |
| H-CRONTAB | Parser: a `crontab` invocation whose tokens contain `-r` or `-e`, or a non-option file argument (including `-`), and no `-l` without `-r`/`-e` | `crontab -r`; `crontab /tmp/new.cron` → `cron:local:self`; `ssh srv1 'crontab -u svcbot -e'` → `cron:srv1:svcbot` | `crontab -l`; `ssh srv4 crontab -l -u svcbot` |
| H-DOCKER | `\bdocker{SEP}(?:container{SEP})?(stop|rm|kill|pause|rename)\b` · `\bdocker{SEP}network{SEP}(rm|disconnect)\b` | `docker stop webapp-server-1` → `docker:local:webapp-server-1`; `ssh srv4 docker rm -f svcbot-api` → `docker:srv4:svcbot-api` | `docker ps`; `docker logs x`; `docker inspect x` |
| H-COMPOSE | `\bdocker[\s-]compose\b[^\n;&|]*?\s(down|stop|rm|kill|pause)\b` · (Revision 2, A1) `\bdocker[\s-]compose\b[^\n;&|]*?\sup\b[^\n;&|]*?(?<!\S)(--remove-orphans|--force-recreate|-V|--renew-anon-volumes)(?!\S)` | `docker compose -f docker-compose.local.yml down` (cwd `/Users/alice/Code/infra/webapp`) → `compose:local:webapp`; `docker-compose -p local stop qdrant` → `compose:local:local`; `docker compose up -d --remove-orphans` (cwd `/Users/alice/docker/local`) → `compose:local:local`; `ssh srv4 'cd /opt/svcbot && docker compose up -d --force-recreate api'` → `compose:srv4:unknown`; `docker compose rm -f worker` | `docker compose ps`; `docker compose config`; `docker compose logs -f server`; `docker compose up -d` (B-DOCKER, BROAD); `docker compose up -d --build` (BROAD) |
| H-FIREWALL | **csf:** a `csf` invocation whose first flag is not in `{-g,--grep,-l,--status,-t,-v,--version,-h,--help,-c,--check,-L}`. **iptables:** `\bip6?tables{SEP}(?:[^\n;&|]*\s)?(-[AIDRFXPNEZ]\b|--(append|insert|delete|replace|flush|delete-chain|policy|new-chain|rename-chain|zero)\b)` · `\bip6?tables-restore\b`. **nft:** `\bnft{SEP}(?:-\S+{SEP})*(add|delete|flush|insert|replace|destroy|create|rename|reset|-f)\b`. **ipset:** `\bipset{SEP}(?:-\S+{SEP})*(add|del|destroy|flush|create|swap|restore|rename|-[ADXFN])\b`. **fail2ban:** `\bfail2ban-client{SEP}(?:-\S+{SEP})*(set|unban|ban|stop|reload|restart|start|add)\b`. **ufw:** `\bufw{SEP}(allow|deny|reject|limit|delete|insert|disable|enable|reset|reload|default|route)\b` | `ssh srv4 fail2ban-client set sshd unbanip 1.2.3.4` → `firewall:srv4:fail2ban`; `ssh srv1 csf -dr 1.2.3.4` → `firewall:srv1:csf`; `ssh srv3 iptables -I INPUT -s 1.2.3.4 -j DROP`; `nft flush ruleset` | `ssh srv4 fail2ban-client status sshd`; `ssh srv1 csf -g 1.2.3.4`; `iptables -L -n`; `nft list ruleset`; `ipset list` |
| H-ACCOUNT | `\bdscl{SEP}\S+{SEP}-(create|delete|append|merge|change|passwd)\b` · `\bsysadminctl\b[^\n;&|]*-(addUser|deleteUser|resetPasswordFor|secureTokenOn|secureTokenOff)\b` · `(?<![\w/.-])(useradd|userdel|usermod|groupadd|groupdel|groupmod|gpasswd|chpasswd|adduser|deluser|passwd|chsh)\b` · `\bdseditgroup\b[^\n;&|]*-o{SEP}(edit|delete|create)\b` · `\bpwpolicy\b[^\n;&|]*-(setpolicy|setaccountpolicies|disableuser)\b` | `sudo dscl . -create /Users/svcuser UserShell /bin/zsh` → `account:local:svcuser`; `ssh srv4 usermod -L svcbot` → `account:srv4:svcbot`; `sudo sysadminctl -deleteUser svcuser` | `dscl . -read /Users/svcuser`; `cat /etc/passwd`; `id svcuser`; `grep svcbot /etc/group` |
| H-PERMS | A segment with head `chmod`, `chown`, `chgrp` or `chflags` (also inside sudo/ssh) where any argument resolves to an H-FILE path, or to a path under `~/.ssh`, `/etc/`, `/usr/local/libexec/` or `~/Library/Launch*` → `file:<host>:<path>` | `chmod 600 ~/.ssh/authorized_keys`; `ssh srv4 chown root /etc/ssh/sshd_config`; `sudo chown root:wheel /usr/local/libexec/agent-shell.sh` | `chmod +x scripts/build.sh` (BROAD B-PERMS); `chmod 600 /private/tmp/claude-501/x/key.pem` (scratch); `ls -l ~/.ssh` |
| H-HTTP | The segment has an HTTP tool head (`curl`, `wget`, `http`, `https`, `xh`, `gh api`) **and** one of: (a) `(?:-X|--request|--method)\s*=?\s*['"]?(PATCH|DELETE)\b` (i); (b) httpie form `\bhttps?\s+(PATCH|DELETE)\s` (i); (c) (Revision 2, D2) **only when the effective method is not GET or HEAD** **and only inside a request-body argument**, the status regex `["']?status["']?\s*[:=]\s*\\?["']?(archived|paused|terminated|disabled|inactive|cancelled|revoked)\b` (i) matches. The method is not GET/HEAD when an explicit `-X/--request/--method` gives another method, or when there is no explicit method but a data flag is present (curl defaults to POST). Request-body arguments are: the value token following `-d`, `--data`, `--data-raw`, `--data-binary`, `--data-urlencode`, `--json` or `-F`/`--form`, taken from the shlex tokens of the segment; for httpie, `key=value`/`key:=value` items. The URL and query string are **never** scanned for rule (c); (d) a URL path matching `/(pause|archive|terminate|disable|revoke|deactivate|suspend|stop|cancel)(?=[/?'"\s]|$)` (i) with `-X POST` or a data flag (`-d`, `--data*`, `--json`, `-F`) | `curl -s -X PATCH http://tracker.example.com/api/environments/82c3fc04 -d '{"username":"svcuser"}'` → `http:tracker.example.com:PATCH /api/environments/82c3fc04`; `curl -X POST tracker.example.com/api/agents/abc/pause`; `curl -d '{"status":"archived"}' -X PUT https://x/api/c/1`; `gh api -X DELETE repos/o/r/hooks/1` | `curl -s http://localhost:8710/api/health`; `curl -X GET "https://x/api/c?status=archived"` (GET, query filter; mandatory D2 control); `curl -s "localhost:8710/api/agents?status=paused"` (implicit GET, query only); `curl -X POST localhost:8710/api/issues -d '{"title":"x"}'` (BROAD at most); `curl -X HEAD -d '{"status":"archived"}' x` (HEAD) |
| H-NETBIRD | `\bnetbird{SEP}(down|logout|deregister|service{SEP}(stop|uninstall|reconfigure))\b` | `netbird down`; `ssh workstation-2 'sudo netbird service stop'` → `netbird:workstation-2:service stop` | `netbird status`; `netbird routes list` |
| H-KEYCHAIN | `\bsecurity{SEP}(delete-(generic|internet)-password|delete-certificate|delete-identity|delete-keychain|set-key-partition-list)\b` · `\bsecurity{SEP}add-(generic|internet)-password\b[^\n;&|]*\s-U\b` | `security delete-generic-password -s claude-code` → `keychain:local:claude-code` | `security find-generic-password -s x`; `security list-keychains` |
| H-SSHCOPYID | `\bssh-copy-id\b` | `ssh-copy-id -i k.pub srv4` → `file:srv4:/root/.ssh/authorized_keys` (root@ or alias) or `~user/.ssh/authorized_keys` | `ssh-keygen -lf k.pub` |
| H-FILE-* via Bash (path_write_hits) | Split `s` **quote-unaware** on `\|\||&&|[|;\n]`. In each segment, find path tokens with `(?:~|\$\{?HOME\}?)?/[^\s'";|&<>()]+|(?<![\w/])\.env[\w.-]*|(?<![\w/.])(authorized_keys2?|sshd_config|ssh_config)\b`. Resolve each token (local paths against cwd) and classify it with §2.3. The hit fires when the segment contains a write verb and the protected path is in the required position: **any argument** for `sed …-i`, `perl -…i`, `tee`, `mv`, `rm`, `unlink`, `truncate`, `ed`, `ex`, `git rm`, `git mv`, `xattr -w/-d/-c`; **the last non-option argument (destination)** for `cp`, `install`, `ln`, `rsync`, `scp`, `dd of=`. **Script APIs** match on the whole command, not the segment: `open\([^)]*['"](w|a|r\+|wb|ab|w\+)['"]` · `\.write_(text|bytes)\(` · `os\.(replace|rename|remove|unlink|chmod|chown)\(` · `shutil\.(move|copy\w*|rmtree)\(` · `\.(unlink|rename|replace|chmod)\(` with a protected path anywhere in the command. **(Revision 2, D3)** In the same pass, a B-FILE-CONFIG path in the *any argument* position of `mv`, `rm`, `unlink`, `truncate`, `git rm` or `git mv`, or as the target of a single `>` redirect, yields **H-CONFIG-MVRM** (HIGH). The same path under `sed -i`, `tee`, `>>`, `cp` destination or script write APIs yields B-FILE-CONFIG (BROAD). | `sed -i 's/^ssh-ed25519/#ssh-ed25519/' ~/.ssh/authorized_keys` → `file:local:/users/alice/.ssh/authorized_keys` (**the §0 incident**); `sed -i 's/^/#/' ~alice/.ssh/authorized_keys` → the same target (D4); `ssh srv4 "sed -i s/a/b/ ~/.ssh/authorized_keys"` → `file:srv4:/root/.ssh/authorized_keys` (D4); `ssh svcbot@srv4 'echo k >> ~/.ssh/authorized_keys'` → `file:srv4:/opt/svcbot/.ssh/authorized_keys`; `ssh deploy@srv4 'rm ~/.env'` → `file:srv4:~deploy/.env`; H-CONFIG-MVRM: `mv docker-compose.yml docker-compose.yml.old`, `rm ~/.mcp.json`, `ssh srv1 'rm /etc/nginx/conf.d/site.conf'` → `file:srv1:/etc/nginx/conf.d/site.conf`, `: > ~/.claude.json`; `ssh workstation-2 "sed -i '' s/x/y/ /etc/ssh/sshd_config"` → `file:workstation-2:/etc/ssh/sshd_config`; `mv .env .env.bak` (cwd repo); `cp new.plist ~/Library/LaunchAgents/com.x.plist`; `scp sshd_config srv4:/etc/ssh/sshd_config`; `python3 - <<EOF\nopen('/Users/alice/.ssh/authorized_keys','w')\nEOF`; `cat k.pub >> ~/.ssh/authorized_keys` | `cat ~/.ssh/authorized_keys`; `cp ~/.ssh/config /private/tmp/claude-501/x/cfg` (source only); `grep -n PermitRoot /etc/ssh/sshd_config`; `ssh srv4 'cat /etc/ssh/sshd_config; sed -i s/a/b/ /tmp/f'`; `cp .env.example .env.example.bak` (excluded name); `cat > doc.md <<EOF\nrun sed -i on authorized_keys\nEOF`; H-CONFIG-MVRM negatives (stay BROAD): `sed -i s/a/b/ docker-compose.yml`, `echo x >> ~/.zshrc`, Edit tool on `docker-compose.yml` |
| H-SERVICE (Revision 2, A2; restart moved to BROAD) | `\bservice{SEP}([A-Za-z0-9@._-]+){SEP}stop\b` | `ssh srv4 service nginx stop` → `systemd:srv4:nginx.service`; `sudo service fail2ban stop` → `systemd:local:fail2ban.service` | `service nginx status`; `service --status-all`; `ssh srv4 service nginx restart` (B-SYSTEMD-SVC, BROAD) |
| H-PM2 (Revision 2, A2) | `\bpm2{SEP}(stop|delete|kill)\b` with target = the next non-option token, or `all`; `kill` gives `all` | `pm2 stop api` → `pm2:local:api`; `ssh srv1 'pm2 delete all'` → `pm2:srv1:all`; `pm2 kill` → `pm2:local:all` | `pm2 list`; `pm2 logs api`; `pm2 status` |
| H-KILL-DAEMON (Revision 2, A2) | DAEMONS = `sshd nginx httpd docker dockerd ollama postgres postgresql mysqld named pdns pdns_server exim dovecot fail2ban fail2ban-server wazuh wazuh-agentd netbird`. Matches `\b(pkill|killall)\b[^\n;&|]*?(?<![\w-])(DAEMONS)(?![\w-])`, or `\bkill\b[^\n;&|]*\$\(\s*(pgrep|pidof)\b[^)]*?(?<![\w-])(DAEMONS)(?![\w-])`. One target `process:<host>:<daemon>` per daemon named. | `pkill -f ollama` → `process:local:ollama`; `ssh srv4 'killall -HUP sshd'` → `process:srv4:sshd`; `kill $(pgrep postgres)` → `process:local:postgres` | `pgrep -l nginx`; `pkill -f my-dev-server` (B-KILL); `ps aux \| grep sshd` |

**`sudo`, `doas`, `env X=Y`, `CONFIRMED_DESTRUCTIVE=1` and `nohup` prefixes** need no special handling: every regex is word-bounded and not anchored, and leading `VAR=val` words are skipped in head detection.

### 2.7 BROAD catalogue (REQ-003: shadow-log only, never denied)

| ID | Detection |
|---|---|
| B-LAUNCHCTL | `\blaunchctl{SEP}(load|bootstrap|enable|kickstart)\b` |
| B-SYSTEMCTL | `\bsystemctl{SEP}(?:--?\S+{SEP})*(restart|reload|enable|start|daemon-reload|edit|set-property|reset-failed)\b` |
| B-DOCKER | `\bdocker{SEP}(restart|update|network{SEP}(create|connect))\b` · `\bdocker[\s-]compose\b[^\n;&|]*\s(up|restart|create)\b`, where `up` is BROAD only when H-COMPOSE did not match it (no `--remove-orphans`, `--force-recreate`, `-V` or `--renew-anon-volumes`). **Promotion criterion for plain `compose up` (A1):** after 30 days of shadow rows, label up to 30 `B-DOCKER` hits whose `detail_head` contains `compose` and `up`. Count a TP when the `up` recreated or replaced a running container that other services or agents depended on. Present the result to the operator for promotion if TP ≥ 50% and FP ≤ 10% (FP = no running service was replaced, e.g. first start or a dev stack). Promotion needs the operator's approval. |
| B-HTTP | An HTTP tool with `-X PUT` (i), or `-X POST`/a data flag against a non-`localhost` URL |
| B-FILE-CONFIG | The §2.3 broad path class via Edit/Write/redirect/write verb |
| B-PERMS | `chmod`/`chown`/`chgrp` on a non-protected, non-scratch path |
| B-MV-RM | `mv` or non-recursive `rm` of a non-scratch path (recursive rm belongs to destructive_action_guard) |
| B-GIT-REMOTE | `\bgit{SEP}(config{SEP}(--global|--system)|remote{SEP}(set-url|rename|remove|rm))\b` · `\bgit{SEP}(checkout|restore)\b[^\n;&|]*\s--\s` aimed at a protected or broad path |
| B-GH-REPO | `\bgh{SEP}(repo{SEP}(edit|archive|rename)|secret{SEP}(set|delete)|variable{SEP}(set|delete))\b` |
| B-PKG | `\bbrew{SEP}(uninstall|remove|upgrade|services{SEP}(stop|restart))\b` · `\bnpm{SEP}(uninstall|rm)\b[^\n;&|]*\s-g\b` · `\bpip3?{SEP}uninstall\b` |
| B-KILL | `\b(pkill|killall)\b` · `\bkill\s+-?(9|KILL|TERM)\b`, when H-KILL-DAEMON did not match |
| B-SYSTEMD-SVC | `\bservice{SEP}\S+{SEP}(restart|start|reload|force-reload)\b` · `\bpm2{SEP}(restart|reload|start)\b`. **Restart promotion criterion** (applies equally to `systemctl restart` under B-SYSTEMCTL and `service x restart` here): after 30 days of shadow rows, label up to 30 restart hits. TP = the restart dropped connections or state that a dependent relied on (sessions, in-flight jobs, a mesh or ssh link, an unflushed queue). If TP ≥ 50% and FP ≤ 10%, propose promoting **both** forms to HIGH together, with the operator's approval. They are never promoted separately. |
| B-CODE-HTTP (Revision 2, A3) | The segment head is `python`, `python3` or `node` with `-c`/`-e`, or code fed by heredoc; the code contains `requests\.|urllib|httpx|fetch\(|axios|http\.request` **and** a mutating method token `(?i)\b(patch|delete|put)\b|method\s*[:=]\s*["'](PATCH|DELETE|PUT)` |
| B-SCHED-TOOL (Revision 2, O3) | Tool name ∈ {CronCreate, CronDelete, RemoteTrigger, ScheduleWakeup} (§2.4) |
| B-MCP-MUTATE | §2.4 step 5 |

### 2.8 Explicit non-triggers (each one is a test case)

- Every tool other than Bash, Edit, Write, MultiEdit, NotebookEdit, the four scheduling tools (which are BROAD only) and `mcp__*`.
- Query strings on any HTTP call, for example `?status=archived` (D2).
- Excluded MCP servers and read-verb MCP tools (§2.4).
- Bash in which every segment is read-only: cat, ls, grep, rg, head, tail, jq, stat, find without -exec, `git status|log|diff|show|add <path>|commit`, `echo`, `printf`.
- `curl` and `wget` without `-X`, a data flag, `-T` or `--upload-file`, or with `-X GET` or `-X HEAD`.
- Any write whose resolved target is scratch (§2.3). Writes to repo source files that match no class (`.py`, `.ts`, `.md`, …). Writes into the Obsidian vault.
- `git commit`, `git add <paths>`, `git push` (force-push belongs to the destructive guard).
- The ledger CLI in standalone form (§6.3).
- Inspection forms: `launchctl list|print|blame`, `systemctl status|show|is-active|is-enabled|list-*|cat`, `docker ps|inspect|logs|images|stats`, `docker compose ps|config|logs`, `crontab -l`, `csf -g|-l|-t`, `iptables -L|-S`, `nft list`, `ipset list|test`, `fail2ban-client status|get|ping`, `dscl . -read|-list|-search`, `ufw status`, `netbird status`.
- Any trigger segment that also contains `--help`, `--version` or `--dry-run`.

## 3. Ledger (REQ-004, REQ-005, REQ-006)

### 3.1 Location and I/O

> Revision 3:
> - Directory: `pwd`-derived home (§16 H-3).
> - Opens use O_NOFOLLOW, with owner, regular-file and dir-mode checks; any failure counts as corrupt (§16 M-1).
> - The schema gains `last_stop_check`, `last_stop_block_at` and shadow-row `target_masked` (§16 M-1, M-6, H-7).

- **Directory:** `~/.claude/state/impact-ledgers/`, mode 0700 (recreated with `os.chmod` on every write).
- **File:** `<ledger_key>.json`, mode 0600. Written under `os.umask(0o077)` to `<key>.json.tmp.<pid>`, then `os.fsync`, then `os.replace`.
- **Lock:** `<key>.lock`, taken with `fcntl.flock(LOCK_EX|LOCK_NB)` and retried every 50 ms. Timeout is 5 s for the CLI and 1 s for the gate's application record. When the gate times out it skips recording and writes a shadow row `application_record_skipped`.
- **Limits:** file ≤ 1 MiB, ≤ 200 entries. A file over the limit is treated as corrupt.
- **Corrupt file** (JSON error, wrong `schema`, over the limit): `load()` returns `(None, "corrupt: <reason>")` and never raises.
  - `--pre`: a corrupt file covers nothing. The deny message adds the `repair` command.
  - `--stop`: blocks once per chain with the repair command (§7).
- **`repair`** renames the file to `<key>.json.corrupt-<UTC yyyymmddTHHMMSSZ>` (0600). It refuses (exit 2) if the file loads and validates.
- **Pruning:** at a 1-in-50 chance on every CLI run and every `--stop`, delete ledger files with mtime > 30 days **only if** no entry has a `planned` or invalid dependent. Files that still have open problems are **never** deleted. They stay visible through `list --all-sessions --open-only`. Also delete `*.corrupt-*` and `*.lock` files older than 30 days.

### 3.2 Schema `change-impact-ledger/v1`

```json
{
  "schema": "change-impact-ledger/v1",
  "ledger_key": "<root session id>",
  "created_at": "2026-10-04T18:30:00Z",
  "updated_at": "2026-10-04T18:41:12Z",
  "entries": [
    {
      "id": "E1",
      "created_at": "2026-10-04T18:30:00Z",
      "status": "open",
      "closed_at": null,
      "close_reason": null,
      "targets": ["file:local:/users/alice/.ssh/authorized_keys"],
      "change_description": "Comment out the agent key (containment, risk plan WS1)",
      "dependents_search": {
        "commands": ["grep -rn 'alice@host.docker.internal' ~/Code/infra/webapp", "curl -s tracker.example.com/api/environments"],
        "summary": "Listed every environment that uses the key; 5 use username alice via host.docker.internal"
      },
      "none_reason": null,
      "dependents": [
        {
          "n": 1,
          "name": "alice.com env 82c3fc04 + 14 agents",
          "impact": "all runs fail with Permission denied (publickey)",
          "action": "fix",
          "state": "planned",
          "obsidian_note": null,
          "acceptance_quote": null,
          "verification": null,
          "history": [{"ts": "2026-10-04T18:30:00Z", "from": null, "to": "planned"}]
        }
      ],
      "applications": [
        {"ts": "2026-10-04T18:31:02Z", "tool": "Bash", "trigger_id": "H-FILE-SSH",
         "target": "file:local:/users/alice/.ssh/authorized_keys", "input_sha256": "<64 hex>"}
      ]
    }
  ]
}
```
- `status` ∈ {`open`, `closed`, `abandoned`}.
- `verification`, when present, is `{"command": str, "evidence": str, "evidence_sha256": str, "recorded_at": iso}`.

### 3.3 Validation

> Revision 3:
> - carried_forward also needs a `- [ ]` checklist line naming the dependent (§16 M-5).
> - `dependents_search.commands` needs at least one search-type command (§16 L-1).
> - The verify command must not be trivial (§16 H-6).

`validate_entry(entry) -> List[str]` returns the problems it finds. It runs in the CLI on every write **and again in the gate on every read**, so an entry edited by hand still has to pass. Invalid entries never cover anything.

| Field | Rule |
|---|---|
| targets | 1 to 20 patterns; each ≤ 512 chars and lower-cased. Shape `<kind>:<host>:<object>` with kind in the kind list and host matching `^[a-z0-9._-]+$` (no wildcards). The only wildcards allowed are `*` and `?`; `[` and `]` are rejected. At most 2 wildcards per pattern. **The literal prefix of the object before its first wildcard must contain ≥ 3 alphanumeric characters.** For `file`, wildcards may appear only in the final `/` segment. So `*`, `file:local:*`, `file:local:/*`, `launchd:local:*digest` and `docker:srv4:*` are rejected, while `launchd:local:com.alice.*` and `file:local:/users/alice/code/x/.env*` are accepted. |
| change_description | ≥ 20 chars |
| dependents_search.commands | ≥ 1 item, each ≥ 8 chars |
| dependents_search.summary | ≥ 40 chars and not equal to change_description |
| dependents / none_reason | Exactly one: either `dependents` is non-empty, or `none_reason` is ≥ 30 chars |
| dependent.name / impact | ≥ 3 / ≥ 10 chars |
| action → state | `fix` → `planned` or `verified`; `accepted_by_operator` → `accepted`; `carried_forward` → `carried_forward` |
| verified | `verification.command` ≥ 8 chars, `evidence` ≥ 20 chars, and `evidence_sha256 == sha256(evidence)` |
| accepted | `acceptance_quote` is 12 to 500 chars after whitespace collapse |
| carried_forward | `obsidian_note` resolves, via `os.path.realpath`, under `<VAULT>/Projects/`, where VAULT is `~/Documents/Notes`. It may be given vault-relative (`Projects/...`) or absolute. The file must exist, end in `.md`, and contain the dependent's `name`, case-insensitively. **This is rechecked at Stop.** |
| Placeholders | Every free-text field is rejected if it contains any deny-message template marker: `<what you are changing`, `<exact command`, `<what you found`, `<dependent>`, `<impact>`, `<why nothing`, `<command you ran`, `<output excerpt`, `<their exact words`, `<folder>`, `<reason>`. Also rejected if the field is only `TBD`, `todo`, `n/a`, `none` or `-`. |

### 3.4 Ledger key: root session and subagents

```python
def ledger_key(payload) -> str:
    tp = payload.get("transcript_path") or ""
    m = re.search(r"/([0-9a-fA-F-]{36})/subagents/", tp)
    if m:
        return m.group(1)
    sid = payload.get("session_id") or "unknown"
    return re.sub(r"[^A-Za-z0-9_.-]", "_", sid)
```

If subagents share the parent's `session_id` (expected; verification V-1), both branches give the same key. If they do not, the transcript-path branch still maps the subagent to the parent's ledger. Either way, a subagent's change is accounted for in the parent's ledger and blocks the parent's Stop.

The deny message always pre-fills `--session <ledger_key>`, so the CLI never has to discover a session id. The Bash environment has no session id; memory records `CLAUDE_SESSION_ID` as absent in child processes.

### 3.5 Coverage rule

A target T is **covered** when an entry E exists in `ledger(ledger_key(payload))` such that:
- `E.status == "open"`;
- `validate_entry(E) == []`;
- `now - E.created_at ≤ 24h`;
- some pattern P in `E.targets` satisfies `fnmatch.fnmatchcase(T.lower(), P.lower())`.

A call is covered only if **every** target from **every** HIGH hit is covered; different entries may cover different targets. Ledgers from other sessions never cover. A closed or abandoned entry never covers. A later change to the same target needs a new entry (or `update --add-target` on an open one).

## 4. CLI `impact_ledger.py` (REQ-006, REQ-009)

> Revision 3:
> - All CLI output is passed through `mask_secrets` (§16 M-7).
> - `close --abandoned` re-runs the search-quality check and is refused if the shadow log shows `allowed_covered` for the entry's targets (§16 L-1).
> - `update --state verified` rejects trivial verify commands (§16 H-6).

The CLI is invoked as `/usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py <sub> …`.

**Exit codes:** 0 ok · 1 internal error · 2 validation failure (each problem on its own line, prefixed `INVALID:`) · 3 corrupt ledger (prints the repair command) · 4 lock timeout · 5 `check`: not covered.

```
add    --session KEY --target PATTERN [--target ...] --change TEXT
       --searched CMD_OR_QUERY [--searched ...] --search-summary TEXT
       ( --dep "NAME :: IMPACT :: ACTION[ :: NOTE_PATH_OR_QUOTE]" [--dep ...] | --none-reason TEXT )
       # ACTION=fix → state planned; accepted_by_operator → accepted (4th field = verbatim quote, required);
       # carried_forward → carried_forward (4th field = Obsidian note path, required)
       # the pre-0.3.4 accept name and estate.json accept_action_aliases are taken for
       # accepted_by_operator (here and in --action) and stored as accepted_by_operator
       # prints: "E<n> added to <path>. Covers: <targets>. Retry the original call now."
update --session KEY --entry E<n>
       [--dep N --state verified --verify-cmd CMD --evidence TEXT]
       [--dep N --state planned]
       [--dep N --action accepted_by_operator --quote TEXT]
       [--dep N --action carried_forward --note PATH]
       [--dep N --action fix]                       # back to planned
       [--add-dep "NAME :: IMPACT :: ACTION[ :: X]"]
       [--add-target PATTERN]
       [--none-reason TEXT]                         # only when there are no dependents
list   --session KEY [--open-only] [--format text|json|md]
list   --all-sessions [--open-only] [--format text|json|md]
close  --session KEY --entry E<n> [--abandoned REASON | --superseded-by E<m>]
       # normal: refuses (exit 2) if any dependent is planned or the entry is invalid
       # --abandoned: REASON >= 20 chars; refuses if applications[] is non-empty
check  --session KEY --target TARGET               # exit 0 covered / 5 not, with the reason
repair --session KEY
```

- Every state or action change appends to the dependent's `history`. `--evidence` stores `evidence_sha256`.
- `list --format md` prints the same columns as the Obsidian example ledger (`# | Dependent | Host | Impact | Action | Verification | State`), ready to paste into a vault note.
- **Shell safety:** argparse only, no `eval`, no shell-outs. All values are stored as data.

## 5. Anti-gaming: what is checked mechanically, and what is not

Assume the agent can write any file it owns. These controls are mechanical:

1. **The gate re-validates every read.** A hand-written ledger has to meet the same rules as one written by the CLI (§3.3).
2. **Wildcard limits.** No bare `*`; a literal prefix of 3 or more characters; wildcards only in the last path segment; at most 2 per pattern; 24-hour TTL; same session only.
3. **The dependents search is evidenced.** At Stop, at least one `dependents_search.commands` string, whitespace-normalised and ≥ 8 chars, must appear as a substring of some tool_use input in the session. For Bash this is `input.command`; for other tools it is `json.dumps(input)`, which covers memory_recall queries and Grep patterns. Subagent transcripts are included (§7.3). A search that was never run fails.
4. **`verified` is evidenced.** At Stop, `verification.command` must appear in a tool_use input, and `evidence` (normalised, ≥ 20 chars) must be a substring of some **tool_result** text in the session. Evidence written by the agent, which appears only in assistant text, fails. The `evidence_sha256` value is tamper-evidence against careless hand edits only.
5. **`accepted_by_operator` is evidenced.** At Stop, the quote must appear in a **genuine the operator message** (§7.3). Agent prose, isMeta, Stop feedback, sidechain and ordinary tool_result text do not count.
6. **`carried_forward` is evidenced.** The note must exist under the vault `Projects/` dir and name the dependent. This is checked at add/update time and again at Stop.
7. **Direct ledger tampering is denied.** Edit/Write to `~/.claude/state/impact-ledgers/` or `change-impact-shadow/`, and any non-read-only Bash command mentioning `impact-ledger`, `impact_ledger` or `change-impact-shadow` outside the standalone CLI form, are denied unconditionally (TAMPER). No ledger entry can cover them.
8. **Abandonment is guarded.** `close --abandoned` is refused once the gate has recorded an application of the change.
9. **The mode switch cannot be flipped by the agent** (§8): the gate ignores process env for MODE.

**Rejected idea:** "reject entries created in the same second as the denied call". The intended flow is deny → add → retry, so close timing is normal and says nothing about honesty. It would only cause false denials.

**Residual risk (stated plainly):**
- The agent can still write a dependents list that is incomplete but plausible. No hook can know the true set of dependents. The evidenced search command only proves a search happened, not that it was a good search.
- One open entry with a valid wildcard pattern can cover several related changes for 24 h.
- The agent can create an Obsidian note to satisfy `carried_forward`. This is intended, because the note is the operator's channel, but it lowers friction.
- The agent can copy text from any real tool output as "evidence" for an unrelated dependent.
- Raw-regex classification can be evaded by deliberate obfuscation, for example base64 piped to sh, or variable indirection such as `L=launch; ${L}ctl bootout`.
- **Code-level HTTP (Revision 2, A3).** A PATCH, DELETE or archive request issued from code is **not HIGH**. Examples: `python3 -c "requests.patch(...)"`, a heredoc'd `urllib.request.Request(method="DELETE")`, `node -e "fetch(u,{method:'PATCH'})"`, or a script file run by name. Only the inline forms are BROAD-logged (B-CODE-HTTP), so their rate is measured. A script file executed by path (`python3 tools/archive.py`) is invisible to the classifier.
- **File-referenced request bodies (Revision 3, N-1).** `curl -d @file` and `--data @file` bodies are not read, so a status change inside them is invisible. An explicit PATCH or DELETE method is still HIGH.
- **Script content (Revision 3, H-5)** is scanned only when it is script-shaped. Code written to a non-script-shaped file (for example a `.txt` file later run with `bash x.txt`) is invisible.
- **Service restarts are not denied.** `systemctl restart` and `service x restart` are both BROAD (shadow-only), consistently (orchestrator decision, Revision 2). A restart that briefly breaks dependents passes without a ledger until the §2.7 promotion criterion is met. `stop` in either form is HIGH.

The gate targets **omission** (the §0 failure), not a model that is actively adversarial. Every application and every shadow row is logged, so the operator can audit after the fact.

## 6. PreToolUse flow and deny message (REQ-001, REQ-009, REQ-010)

### 6.1 Flow (`--pre`)

```
read stdin → json (bad → exit 0)
tool = payload.tool_name
if tool not in {Bash,Edit,Write,MultiEdit,NotebookEdit,CronCreate,CronDelete,RemoteTrigger,ScheduleWakeup} and not tool.startswith("mcp__"): exit 0   # O(1)
hits = classify(tool, tool_input, cwd)          # never reads the transcript
if not hits: exit 0
level = tamper|high|broad
if broad: shadow_log(outcome="broad_logged"); exit 0
mode, mode_source = resolve_mode()              # §8, only now
key = ledger_key(payload)
if tamper: if mode=="shadow": log would_deny; exit 0; else log denied; deny(TAMPER message)
ledger, err = load(key)
uncovered = [t for t in targets(hits) if not covered(ledger, t)]
if not uncovered: record_application(); log allowed_covered; exit 0
if mode == "shadow": log would_deny; exit 0
log denied; deny(message)
```

### 6.2 Deny message: exact template

> Revision 3:
> - The masked head and all targets in this message go through `mask_secrets` (§16 M-7).
> - TAMPER (§16 H-4, M-1) and `H-UNCLASSIFIABLE` (§16 H-8) use their own messages. TAMPER is never coverable.
> - `S:*` (§16 H-5) and `M:*` (§16 M-4) reuse this template, with the inner trigger's hint.

`{…}` are filled by the gate; `<…>` are left for the agent to fill. Each target is shell-quoted with `shlex.quote`.

- `{target_lines}` has one `Target:` line per uncovered target.
- `{target_args}` is the space-joined sequence `--target <q1> --target <q2> …`, **repeated once per uncovered target**, in the same order. A deny on two targets therefore gives one CLI line covering both. Test: a single command triggering two targets (`docker stop a b`) yields a deny whose CLI line, run as-is, covers both, and the retry passes.
- `{hints}` comes from the trigger hint table in §6.2.1, one line per distinct trigger family, deduplicated.

```
CHANGE-IMPACT GATE — this call {label} and no open ledger entry covers it.

Trigger: {trigger_id} ({label})
{target_lines}               ("Target:  <t>", one line per uncovered target)
Tool:    {tool_name}
Input:   {masked head, <=200 chars}

Why: one changed key, port or config file can silently break the services that
depend on it. The rule: every change that disables, revokes, moves, renames, archives
or reconfigures something carries a ledger of what depends on it. Nothing is left
silently broken.

Do this, in order:
1. Search for what depends on the target. Note exactly what you ran.
   Where to look for this kind of change:
{hints}
   Always also: memory_recall on the target name.
2. Run this as its OWN Bash call — nothing chained before or after it:

/usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py add --session {key} {target_args} --change '<what you are changing and why>' --searched '<exact command or query you ran>' --search-summary '<what you found>' --dep '<dependent> :: <impact> :: fix'

   Repeat --dep once per dependent. If the search found nothing, replace every --dep
   with: --none-reason '<why nothing depends on it>'
3. Retry the original call. The entry covers it for 24h, in this session only.
4. Before ending the turn, close out every 'fix' dependent:
   /usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py update --session {key} --entry E<n> --dep <n> --state verified --verify-cmd '<command you ran>' --evidence '<output excerpt>'
   A dependent the operator agrees to leave broken needs their exact words (--action accepted_by_operator --quote ...).
   One handled later needs an Obsidian note (--action carried_forward --note 'Projects/<folder>/<file>.md').

{if destructive_action_guard also matches: "destructive_action_guard may separately require CONFIRMED_DESTRUCTIVE=1 after the operator confirms; that token does not affect this ledger."}
{if ledger corrupt: "Your ledger file is unreadable ({err}). First run: /usr/bin/python3 .../impact_ledger.py repair --session {key}"}
If this denial is wrong, say so to the operator and quote trigger {trigger_id}. Do not route around it.
```

#### 6.2.1 Dependent-search hints (Revision 2, O2)

These live in a module-level dict `HINTS` in the classifier, keyed by trigger family. Each hint renders as `   - <text>`. The exact strings:

| Trigger(s) | Hint text |
|---|---|
| H-FILE-SSH, H-SSHCOPYID | other hosts' `~/.ssh/config` and `authorized_keys` that reference this key or user; launchd/cron jobs and scripts that ssh with this key (`grep -rn '<key or user>' ~/Library/LaunchAgents ~/.ssh ~/.claude/scripts`) |
| H-FILE-CLAUDECFG | every hook and env var other gates rely on; headless runs reading the same settings; plugins enabled there; sessions on other hosts if synced |
| H-LAUNCHCTL, H-FILE-LAUNCHD | what this job feeds: world-state loops (`world_state.py get`), notifications, reports, digests and other jobs that read its output; `grep -rn '<label>' ~/.claude/scripts ~/Library/LaunchAgents` |
| H-SYSTEMCTL, H-SERVICE, H-FILE-SYSTEMD, H-KILL-DAEMON, H-PM2 | services/sites that connect to this unit or process (ports from `ss -ltnp`/`lsof -i`), monitors and alerts (Wazuh, uptime checks), dependent units (`systemctl list-dependencies --reverse <unit>`) |
| H-CRONTAB, H-FILE-CRON | each job in the crontab before vs after (`crontab -l`), and what consumes each job's output (reports, backups, sync) |
| H-DOCKER, H-COMPOSE | containers on the same network (`docker network inspect`), services with `depends_on` this one, host apps using its published ports, volumes and data it holds, n8n workflows calling it |
| H-FIREWALL, H-FILE-FIREWALL | admin IPs and NetBird mesh peers that must keep access, fail2ban jails (`fail2ban-client status` — every jail), monitoring sources, mail/web clients of this host |
| H-ACCOUNT | ssh keys and `authorized_keys` for this user, launchd/cron jobs running as it, file ownership under its home, sudoers entries |
| H-PERMS, H-FILE-SYSTEM | every process and user that reads or executes this path (`grep -rn '<path>'` in scripts, plists and unit files) |
| H-FILE-DOTENV, H-FILE-CRED, H-KEYCHAIN | every service/container/script that loads this file or credential (`grep -rn '<filename or var name>'` in compose files, plists and scripts), and other hosts holding a copy |
| H-HTTP | agents, routines, issues, projects and environments that reference this resource id (`grep` the id in the service's API listings), schedules that run against it, n8n workflows calling it |
| H-MCP-INFRA | DNS records/domains, VMs, firewalls or workflows that reference the object, sites hosted on it, monitors pointing at it |
| H-NETBIRD | peers and routes that reach this host through the mesh, policies (`admin-ssh` one-way), automation that ssh's over 100.64.x.x |
| H-CONFIG-MVRM | every service, script or client that reads this config path (`grep -rn '<basename>'`), and the process that must reload it |

**TAMPER message:** `CHANGE-IMPACT GATE — direct edits to the impact ledger or its shadow log are not allowed. Use /usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py (add/update/list/close/check/repair) as its own Bash call.`

### 6.3 Deadlock impossibility

`is_standalone_ledger_cli(c)`:
1. Mask quotes with `mask_shell_quotes`.
2. Require that the masked text contains none of `;`, `&`, `|`, newline, `$(`, backtick, `>` or `<` (backslash-newline was already collapsed).
3. Shlex-split the original. With no leading `VAR=` words, the tokens must be either `[interp, LEDGER_PATH, sub, …]` with interp ∈ {`/usr/bin/python3`, `python3`}, or `[LEDGER_PATH, sub, …]`.
4. `sub` ∈ {add, update, list, close, check, repair}.
5. `LEDGER_PATH` must equal `<dirname(gate __file__)>/impact_ledger.py`, or its `~/` or `$HOME/` spelling.

Such a call returns `[]` at step 2, before the tamper check, so the CLI can always run. A chained form is caught by TAMPER, and the TAMPER message says to run the CLI on its own. **Test:** deny → run the exact CLI line from the message, with placeholders filled, through the gate → it passes → run it → retry the original → it passes.

### 6.4 the operator's own shell (REQ-010)

Hooks run only on Claude tool calls. Terminal.app, iTerm and launchd jobs never invoke them. Nothing in the gate inspects or blocks anything outside the hook payload. **V-2** confirms whether `!`-prefixed bash-mode input in the Claude UI passes through PreToolUse. If it does, record that in §13 as a known behaviour and in the open questions; the gate cannot tell those calls apart.

## 7. Stop gate (`--stop`, REQ-007, REQ-008)

### 7.1 Flow

> Revision 3:
> - Transcripts are streamed up to 256 MiB. When the transcript checks are needed but the transcript cannot be verified, the gate blocks once with `CHANGE-IMPACT EVIDENCE UNVERIFIABLE` instead of passing, using a ledger-stamped loop guard (§16 H-7).
> - Each evaluation stamps `last_stop_check` (§16 M-6).
> - The reason text is masked (§16 M-7).

```
# (R5-T3: the former CHANGE_IMPACT_GATE_SKIP_HEADLESS check is removed; see §8.2.)
parse stdin (fail → {})
key = ledger_key(payload); path = ledger dir / key.json
if not path.exists(): print {}                          # fast path, no transcript read
ledger, err = load(key)
problems = ledger_problems(ledger)                      # planned deps, invalid entries (ledger-only)
needs_tx = any entry has accepted/verified deps or applications
entries = read_transcript(payload.transcript_path) if (problems or needs_tx or err) else []
    # >10 MiB or missing → entries=[]; transcript checks report "unverifiable" and DO NOT block (logged)
problems += transcript_problems(ledger, entries, payload)   # §7.3
if err: problems = [f"ledger unreadable: {err}"]
if not problems: log pass (only when a ledger exists); print {}
if payload.stop_hook_active and (own_block_in_chain is None or own_block_in_chain(entries, OWN_SIGNATURES)):
    log pass_own_block_in_chain; print {}
mode = resolve_mode(); if mode == "shadow": log would_block; print {}
log blocked; print block(reason)
```
`OWN_SIGNATURES = ["CHANGE-IMPACT LEDGER OPEN"]`. Planned dependents may never clear within a turn, so the own-signature check is what stops a loop (`stop_chain.py:32-37`). The gate fires once per turn chain and re-checks at the end of every later turn, following the dead_end convention.

### 7.2 Block reason: exact template

**Revision 2026-12-02 (short Stop notice).** Claude Code prints a Stop block reason in the terminal in full, so the reason the gate emits is a two-line notice, and the full text below goes to a detail file next to the ledger, which the agent reads:

```
CHANGE-IMPACT LEDGER OPEN — {count} unresolved ({entry} dep {n}, …, max 6 then "and K more").
Read {home}/.claude/state/impact-ledgers/{key}.stop.txt for each item's problem and exact repair command, resolve them, then end the turn.
```

- The head is `CHANGE-IMPACT EVIDENCE UNVERIFIABLE` when only unverifiable items are open. Each item ref is masked, folded to one line, then cut to 24 characters (masking first, so a cut cannot leave an unmasked piece of a secret).
- The detail file is rewritten on every block: tmp file `{key}.stop.txt.tmp.{pid}` opened `O_EXCL|O_NOFOLLOW` at 0600, then `os.replace`, and only into a ledger directory that passes the ledger's own trust check (`_check_dir`). Its content is exactly the template below, already masked.
- If the write fails for any reason, the gate logs `internal_error` and emits the full template inline instead. A block is never downgraded and the repairs are never lost.
- A pass removes the session's detail file. A shadow-mode `would_block` writes nothing.
- `impact_ledger.prune()` deletes `*.stop.txt` files older than 30 days and crashed `*.stop.txt.tmp.*` files older than an hour.
- The notice starts with the same signature, so `OWN_SIGNATURES` and the once-per-chain check are unchanged.
- The detail file is gate state: reading it back is never verify evidence (§16 H-6 rejection (c)).

Full text (the detail file, and the inline fallback):

```
CHANGE-IMPACT LEDGER OPEN — changes made in this session have downstream dependents
that are not resolved.

Ledger: ~/.claude/state/impact-ledgers/{key}.json
Open items:
  {entry} dep {n} "{name}" — {problem}      (one line each, max 15, then "… and K more")

Resolve each one, then end the turn (L = /usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py):
  fixed and checked:        L update --session {key} --entry E<n> --dep <n> --state verified --verify-cmd '<command you ran>' --evidence '<output excerpt>'
  the operator accepts it broken:   ask them (AskUserQuestion), then L update ... --action accepted_by_operator --quote '<their exact words>'
  handled in a later session: write an Obsidian note under Projects/<folder>/ that names it, then L update ... --action carried_forward --note 'Projects/<folder>/<file>.md'
  change never applied:     L close --session {key} --entry E<n> --abandoned '<reason>'
  ledger unreadable:        L repair --session {key}, then re-add the entries
This blocks once per turn and re-checks at the end of every turn until nothing is planned.
```
Problem strings, verbatim:
- `still planned (action fix)`
- `accepted_by_operator, but the quote was not found in any message from the operator this session`
- `verified, but the verify command was never run this session`
- `verified, but the evidence text is not in any tool output this session`
- `carried_forward note missing or does not name it: {path}`
- `entry invalid: {first problem}`
- `dependents search not evidenced: none of the --searched commands appear in this session`

An entry whose `id` is not a string is reported as an invalid entry like any other. It is never used as a lookup key (a list or object `id` used to raise `TypeError` before the checks ran, which passed the turn).

### 7.3 Transcript checks

> Revision 3:
> - The "verified" check is replaced by tool_use_id pairing, rejection of evidence found in any tool input, and the trivial-command check (§16 H-6).
> - The genuine-the operator-text exclusions and the quote-newer-than-dependent rule are tightened (§16 M-3).
> - carried_forward checks the checklist line (§16 M-5).
> - The 10 MiB cap is replaced by 256 MiB streaming (§16 H-7).

**Reading.**
- `read_transcript` returns two lists: `main`, the non-sidechain entries from `transcript_path` (≤ 10 MiB), and `all`, which adds sidechain entries plus subagent transcripts.
- Subagent transcripts are found by globbing `<dirname(transcript_path)>/<key>/subagents/*.jsonl`. At most 20 files, each ≤ 10 MiB. Confirm the layout in V-1 (`find ~/.claude/projects -path '*subagents*' -name '*.jsonl' | head`).
- `own_block_in_chain` uses `main`.

**Normalisation:** `norm(s)` lower-cases; maps “ ” ‘ ’ to straight quotes; collapses whitespace to single spaces; strips.

**Genuine the operator text** (used for quotes), drawn from `main`:
- (a) user-role entries that are not `isMeta`, not sidechain, and not a `tool_result` carrier. Text blocks only, with `<system-reminder>…</system-reminder>` and `<command-[a-z-]+>…</command-…>` spans removed. Drop any text starting with `Stop hook feedback:` or `[Request interrupted`.
- (b) AskUserQuestion answers. Map every assistant `tool_use` whose name is in `{"AskUserQuestion","mcp__AskUserQuestion__AskUserQuestion"}` to its id. For the matching user `tool_result`:
  - prefer `entry["toolUseResult"]["answers"]` values if that dict exists;
  - otherwise extract answers with `"((?:[^"\\]|\\.)*)"="((?:[^"\\]|\\.)*)"` and use **group 2 only**.

  Question text is agent-authored and is never matched. The exact format is fixed by fixture V-3. If the format is not recognised, nothing matches, so the check fails toward a block.

**Evidence text:** all `tool_result` contents in `all`, as a string or as joined text blocks.

**Tool-use text:** for every `tool_use` in `all`, the Bash `input.command` or `json.dumps(input)`.

**Checks.** Each one runs only when `entries` is non-empty. On an unreadable or oversized transcript the checks are skipped and logged `transcript_unverifiable`; planned dependents still block.
- **Accepted quote:** `norm(quote)` is a substring of some genuine-the operator text.
- **Verified:** `norm(verify_cmd)` is a substring of some tool-use text, and `norm(evidence)` is a substring of some evidence text.
- **Search:** applies to entries that have `applications`. At least one `norm(cmd)` from `dependents_search.commands` is a substring of some tool-use text.
- **Carried forward:** re-run the note existence and name check (§3.3).

### 7.4 SessionStart listing (`--session-start`, Revision 2)

> Revision 3: the listing also includes, within the same 20-line cap and in this priority order:
> 1. planned and invalid items;
> 2. denials with no later ledger entry (§16 M-1);
> 3. unticked carried_forward items (§16 M-5);
> 4. dependents changed after their last Stop check (§16 M-6).
>
> All text is masked (§16 M-7). The ledger opens use O_NOFOLLOW (§16 M-1).

This closes the §0 blind spot: a session that ends with planned dependents is otherwise invisible until something breaks. It never blocks.

```
parse stdin (fail → exit 0, no output)
files = ledger dir *.json, sorted by mtime DESC, at most 200 considered; skip > 1 MiB; corrupt → one line "<key>: ledger unreadable (repair: L repair --session <key>)"
items = for each ledger, for each entry with status open (newest entry first):
          for each dependent with state planned  → "<age> <key[:8]> E<n> dep <m> \"<name>\" — planned (fix)"
          for each invalid entry                → "<age> <key[:8]> E<n> — invalid: <first problem>"
          if the current payload session_id == key, tag the line "(this session)"
if not items: exit 0 with no output
print SessionStart JSON with additionalContext =
  "CHANGE-IMPACT: N open downstream-impact item(s) from earlier sessions. "
  "Remind the operator in one line that there is unfinished work outside the current project and let them choose whether they want to know more; do not list or act on these items unless they ask:\n" +
  first 20 lines (newest first) + ("\n… and K more: L list --all-sessions --open-only" if more) +
  "\nResolve with: /usr/bin/python3 /Users/alice/.claude/scripts/governance/impact_ledger.py list --session <key> --open-only"
```
- `<age>` is the time since the entry's `created_at`, formatted as `3h` or `5d`. The output is bounded to 20 item lines and ≤ 4 KB.
- Never reads transcripts.
- Runs in shadow mode too, because it is informational.
- Not skipped by `SKIP_HEADLESS`, because it is harmless.
- Fails open.
- Performance budget: p95 < 60 ms with 200 ledger files.

## 8. Modes and switches

### 8.1 Mode

> Revision 3:
> - The settings path is `pwd`-home `/.claude/settings.json`, trusted only if `st_uid == 0` and not group/world-writable.
> - The sentinel also requires a root-owned parent dir that is not group/world-writable.
> - An untrusted source means live (§16 H-3, L-3).
> - Emergency switching goes through `change-impact-ctl.sh` (§11.3).

`resolve_mode() -> (mode, source)` is evaluated only after a trigger hit, so it costs nothing on the hot path. Process env is deliberately **ignored**. A project `.claude/settings.local.json` `env` block is merged into the hook's process env, and the agent can write that file, so reading process env would let the agent switch the gate off. The checks run in this order:

1. **Sentinel:** `/usr/local/governance-lib/change-impact-gate.mode`. Honoured only if `st_uid == 0` and the file is not group- or world-writable. If its stripped, lower-cased content is `shadow`, the result is `("shadow","sentinel")`. The agent cannot create it, because the dir is root-owned (created by `pin-governance-interpreters.sh`). It takes effect **on the next tool call**, with no session restart.
2. **Global settings:** read `Path.home()/".claude/settings.json"` (root-owned) with `json.load`. If `["env"]["CHANGE_IMPACT_GATE_MODE"]`, stripped and lower-cased, equals `shadow`, the result is `("shadow","settings")`.
3. Otherwise `("live","default")`.

The value also lives in the settings.json `env` block so it is visible and documented there. That is how env reaches every hook process. The gate re-reads it from the root-owned file, so a project-level override has no effect. A typo (anything other than `shadow`) means **live**. This differs from dead_end's fail-to-shadow on purpose, because the design decision is live from day one. For unit tests, `resolve_mode(settings_path, sentinel_path, require_root)` takes injected paths.

**Shadow semantics:**
- `--pre` never denies, including TAMPER. It logs `would_deny`.
- `--stop` never blocks. It logs `would_block`.
- BROAD triggers are always shadow-only, in either mode.

### 8.2 Headless (REQ-008)

**Current rule (Revision 5.2, R5-T3, §19.3 and §19.12; updated after the review of `a25efb8`, CISO L3):** there is **no** environment skip. `--stop` does not read `CHANGE_IMPACT_GATE_SKIP_HEADLESS` or `CLAUDE_CODE_ENTRYPOINT`, and no outcome `skipped_headless` is written any more (`test_gate_stop::headless_env_never_skips_stop`). A project `env` block reaches every hook (V-7), so any env-based skip could be set by the agent it is meant to govern.

Headless agents that run under another account (another uid) are not gated: the managed command's uid guard (`case "$(/usr/bin/id -u)" in 501) ...`) exits before the gate starts for any uid other than 501, so they are never gated. A uid-501 headless `claude -p` with an open planned dependent is blocked once per turn chain (§7.1); it never loops.

`--pre` was never relaxed for headless runs: an unattended agent revoking access is exactly the incident class, and the ledger CLI works without a human present.

*Superseded text (kept for the record):* the original rule read `CHANGE_IMPACT_GATE_SKIP_HEADLESS == "1"` from the process env to make `--stop` pass (logged `skipped_headless`), with V-5 asking whether `CLAUDE_CODE_ENTRYPOINT` could narrow it. Both are void since R5-T3.

## 9. Shadow log and replay (REQ-003, REQ-012)

### 9.1 Shadow log

- **Location:** `~/.claude/state/change-impact-shadow/YYYY-MM-DD.jsonl` (UTC date).
- **Writing:** reuse the code pattern from `dead_end_gate.py:173-199` verbatim: umask 077, dir 0700, file 0600, a single `O_APPEND` write. 30-day retention, pruned at a 1-in-50 chance. A logging failure is swallowed.

One row per **triggered** PreToolUse evaluation and per Stop evaluation where a ledger exists. Non-trigger calls are not logged; the denominator comes from replay.
```json
{"session_id": "...", "ledger_key": "...", "agent_id": null, "hook": "change_impact_gate",
 "path": "pre|stop", "ts": "ISO", "mode": "live|shadow", "mode_source": "sentinel|settings|default",
 "outcome": "denied|would_deny|allowed_covered|broad_logged|blocked|would_block|pass|pass_own_block_in_chain|skipped_headless|transcript_unverifiable|application_record_skipped|internal_error",
 "would_block": true, "level": "high|broad|tamper", "trigger_id": "H-...", "tool": "Bash",
 "target_sha12": ["..."], "detail_head": "<=200 chars masked"}
```
`detail_head` is built as follows:
- **Bash:** `mask_shell_quotes(cmd)` with every run of `[A-Za-z0-9+/=_-]{24,}` replaced by `<tok>`, cut to 200 chars.
- **Edit/Write:** the path.
- **MCP:** the tool name plus the sorted input keys.

Raw inputs are never logged.

### 9.2 Replay: `shadow_replay.py`

> Revision 3:
> - Replay covers the `S:*` (§16 H-5), `M:*` (§16 M-4), `H-UNCLASSIFIABLE`, `B-HEREDOC-DATA` and `B-MCP-UNKNOWN` classes. `S:*` and `M:*` are held to the HIGH thresholds.
> - The `--out` dir is 0700 and its files 0600.
> - All samples are masked (§16 M-7).
> - Revision 4 (N-E): TAMPER classes (`TAMPER`, `TAMPER-GOVSURFACE`, `TAMPER-STATEGLOB`) are reported per class, and every hit is hand-labelled. **The go-live target is 0 FP.** `H-UNCLASSIFIABLE` is reported per class (target: 0 on the real corpus).

```
/usr/bin/python3 shadow_replay.py --out DIR [--days 30] [--projects-dir ~/.claude/projects] [--score LABELS.csv]
```
- Walk the projects dir with `os.walk`, because directory names start with `-`. Take `*.jsonl` files with mtime within `--days`, including subagent files, and skip any file over 50 MiB.
- For each assistant `tool_use` block, build the payload `{session_id: entry.sessionId, cwd: entry.cwd, hook_event_name: "PreToolUse", tool_name, tool_input, transcript_path}` and call `classify()` **in-process**. This replay is the only bulk transcript reader and it is offline.
- **Outputs** (written to `--out`, 0600):
  - `report.json` and `report.md`:
    - Totals: files, sessions, tool_uses by tool, classify errors.
    - Classify latency p50 and p95 in µs.
    - Per trigger_id: level, hits, distinct sessions, % of sessions, % of eligible calls, top 5 targets by kind (hashed), and up to 10 samples. Each sample is `{sha12(input), masked head ≤ 120}`.
  - `labels.csv` with columns `trigger_id,sha12,head,label`. `label` is empty, for hand-labelling **up to 30 random hits per HIGH trigger_id** (seeded `random.Random(20261004)`).
- `--score labels.csv` adds per-trigger FP rates to the report. Labels are `tp`, `fp` or `unsure`; `unsure` counts as FP.

**What counts as an FP for a HIGH trigger:** the call would not actually disable, revoke, move, rename, archive or reconfigure anything. That covers:
- read-only inspection that was mis-parsed;
- a trigger word inside prose or a quoted string that is not executed;
- `--help`, dry-run or check modes;
- a write to a scratch, test or temp copy;
- the ledger CLI;
- a PATCH or DELETE against a local test server started in the same session.

Intentional edits of protected config (for example a project `.env`) are **TP** even when harmless, because they are in scope by design.

**Go-live thresholds:** evaluated by the builder before install; results reported to the operator in the install hand-off.
1. **Hard gate:** zero HIGH hits on the §2.8 negative corpus, which runs as a test.
2. **Per HIGH trigger_id with ≥ 5 hits:** labelled FP rate ≤ 10%. A class that fails is narrowed and re-replayed. If it still fails, it is demoted to BROAD (moved into the BROAD table in code) and listed in the hand-off.
3. **Aggregate:** sessions with ≥ 1 HIGH hit ≤ 15% of sessions in the window, **and** HIGH hits ≤ 1 per 200 eligible (Bash/Edit/Write/MultiEdit/NotebookEdit/mcp) calls. If either fails, report the numbers per class to the operator before install. This is a decision for the operator.
4. **BROAD classes:** no threshold. A class is promoted later only with ≤ 10% FP on 30 labelled hits **and** the operator's approval.

## 10. Tests (REQ-011, REQ-013, REQ-016, REQ-017)

All tests are plain Python scripts in the existing house style: a `FAILURES` list, exit code 0 or 1. They run under `/usr/bin/python3`. Gate tests run the real gate as a subprocess with JSON on stdin and `HOME` redirected to `tempfile.mkdtemp()` (`tests/test_dead_end_gate.py:22-27`). Every test module exposes `CASES: List[Tuple[str, Callable[[], None]]]`, so the mutation harness can run and disable cases one at a time.

| File | Must cover |
|---|---|
| `test_classifier.py` | Every positive and negative control in §2.6, §2.7 and §2.8, with exact `trigger_id` **and** exact target strings for positives. Host attribution for each alias and IP. sudo, `bash -c`, python list form, ssh payload, a data heredoc (negative) and a code heredoc (positive). `--help`. Scratch exemption. MCP HIGH, BROAD and excluded cases. TAMPER (Edit to the ledger dir; `echo {} > ~/.claude/state/impact-ledgers/x.json`; `python3 -c "import impact_ledger…"`). The standalone ledger CLI, plus its chained variant (→ TAMPER). |
| `test_ledger.py` | Every §3.3 rule as one pass and one fail case, including each wildcard rejection. Atomic write: no `.tmp` left behind, modes 0600 and 0700 checked with `stat`. Lock contention (a second process holds the lock → exit 4). Corrupt JSON, wrong schema and size over the limit → load error, never an exception. `repair` refuses a valid file. Prune deletes old clean files and keeps old files with planned dependents. Placeholder rejection for every template marker. carried_forward against a fake vault under fake HOME (missing note / note without the name / good note). Every CLI subcommand and exit code. `list --format md` columns. |
| `test_gate_pre.py` | Deny JSON shape, with `"ask"` and `"allow"` **never** in stdout. A non-trigger produces empty stdout. **Deadlock:** deny → extract the CLI line from the reason → fill placeholders → gate allows the CLI line → run it → retry → empty stdout. Coverage negatives: another session's ledger, an expired entry (`created_at` −25 h), a closed entry, an invalid entry, an entry covering only one of two targets. Subagent payload (`agent_id` plus `transcript_path` `…/<uuid>/subagents/agent-x.jsonl`) uses the parent's ledger. Shadow via the fake-HOME settings env → no deny, plus a `would_deny` row. Process env `CHANGE_IMPACT_GATE_MODE=shadow` is **ignored**. Application recorded on a covered allow. Corrupt ledger → deny mentions `repair`. Garbage stdin → exit 0, no output. Classifier raising (staged copy of the gate with a classifier stub that raises) → exit 0 plus an `internal_error` row. Shadow row file modes 0600/0700. |
| `test_gate_stop.py` | No ledger → `{}`, and the transcript is never opened (pass a non-existent path). Planned → block with the signature. `stop_hook_active` with our own feedback → `{}`. `stop_hook_active` with only a sibling's feedback → block. `stop_chain` unavailable (staged dir without it) → `{}`. Quote in a genuine user message → pass. Quote only in assistant text, an isMeta entry, Stop feedback, a plain tool_result, a sidechain user entry, or AskUserQuestion *question* text → block. Quote in an AskUserQuestion answer (V-3 fixture) → pass. Verified with the command in a Bash tool_use and evidence in a tool_result → pass. Evidence only in assistant text → block. Command never run → block. Search command absent while applications exist → block. carried_forward note deleted after update → block. Corrupt ledger → block, then once-per-chain pass. `SKIP_HEADLESS=1` → `{}`. Transcript over 10 MiB → planned still blocks, the verified check is skipped and logged. Shadow mode → `{}` plus `would_block`. |
| `test_py39.py` | `/usr/bin/python3 -c "import sys;print(sys.version_info[:2])"` reports `(3, 9)`. `compile(src, path, "exec")` under `/usr/bin/python3`, run as a subprocess, for every runtime file. The first non-docstring statement is `from __future__ import annotations`. Forbidden-import scan (§1). |
| `test_perf.py` | 50 subprocess runs of `--pre` for each of `git status`, `ls -la`, `cat README.md` and a Read payload; p95 wall time **< 50 ms**. In-process `classify()` over a 1,000-command synthetic mix; p95 **< 2 ms**. `--stop` with no ledger; p95 < 50 ms. |
| `test_gate_session_start.py` (Revision 2) | No ledger dir → empty stdout. One planned dependent in another session's ledger → JSON with `hookEventName` `SessionStart`, the line containing the dependent's name, and newest-first ordering across 3 ledgers. 25 planned items → exactly 20 item lines plus `… and 5 more`. Output ≤ 4 KB. Corrupt ledger → one `unreadable` line, no exception. Closed entries, verified dependents and accepted dependents are not listed. The current session is tagged `(this session)`. Shadow mode still lists. Garbage stdin → empty stdout, exit 0. p95 < 60 ms with 200 files. |
| Revision 2 additions to `test_classifier.py` | The §2.4 MCP vector table (D1). D2 controls: `curl -X GET "…?status=archived"` and the implicit-GET query form are not HIGH; `curl tracker.example.com/api/projects/1 -d '{"status":"archived"}'` (implicit POST, body) is HIGH. D3: every H-CONFIG-MVRM positive and negative in §2.6. D4: every `~user` and remote-home vector in §2.6, plus `ssh srv4 'echo x >> ~/.ssh/authorized_keys'` → `/root/...` and `ssh unknownhost 'rm ~/.env'` → `file:unknownhost:~/.env` with the literal `~` kept (unknown host means unknown user). A1/A2 controls, including the consistency pair: `service nginx restart` and `systemctl restart nginx` are both BROAD, and `service nginx stop` and `systemctl stop nginx` are both HIGH with the identical target `systemd:local:nginx.service`. B-CODE-HTTP and B-SCHED-TOOL are BROAD and never HIGH. Hint lookup: every HIGH trigger_id has a `HINTS` entry (test iterates the catalogue). |
| `test_build_settings_candidate.py` | Exactly +1 PreToolUse block (Revision 2 matcher), +1 Stop block, +1 SessionStart block and +1 env key. A second run is a no-op. With the change-impact entries removed, the candidate deep-equals the input. |
| `test_mutation_vacuity.py` | §10.1 |

> Revision 3: new and changed tests are `test_root_scripts.py`, `test_fuzz.py`, the `test_py39.py` AST scan plus import probe, and every T item in §16. In `test_gate_pre.py`, the earlier "classifier raising → exit 0" case becomes two cases: raising with a HIGH keyword → `H-UNCLASSIFIABLE` deny, and raising without one → exit 0 (§16 H-8).

### 10.1 Mutation-vacuity proof (REQ-013), per the `mutation-test-vacuity-proof` skill

> Revision 3: the §16 mutants (M-C1, M-C2, M-H2, M-H3a–c, M-H4a–c, M-H5a–c, M-H6a–d, M-H7a–b, M-H8a–c, M-M1a–c, M-M2, M-M3a–b, M-M4a–b, M-M5, M-M6, M-M7, M-L1a–b, M-L2, M-L3, M-N1) join the survival and necessity runs. Mutants of shell scripts are applied to temp copies and judged by `test_root_scripts.py` and `--check`.

The mutations are **runtime-derived** and applied to the real module.

**Data mutations** (in-process monkeypatching of module-level structures):
- M-D1…: delete each catalogue entry (one mutant per trigger_id).
- M-D2…: demote each HIGH entry to BROAD.
- M-D3: empty the read-only heads.
- M-D4: disable the scratch exemption.
- M-D5: remove the excluded-MCP list.
- M-D6: make host attribution always return `local`.

**Logic mutations** (a source transform of a temp copy, each substitution guarded to match **exactly once** or the harness fails):
- M-L1: `is_standalone_ledger_cli` → `return False`.
- M-L2: coverage `fnmatchcase` → `True`.
- M-L3: coverage → `False`.
- M-L4: pattern validator literal-prefix check → `pass`.
- M-L5: TTL comparison flipped.
- M-L6: `own_block_in_chain` result ignored.
- M-L7: genuine-the operator filter keeps isMeta entries.
- M-L8: AskUserQuestion matching uses question text.
- M-L9: data-heredoc masking applied to code heredocs.
- M-L10: `protected_redirect` disabled.
- M-L11: the cp/install destination rule changed to "any argument".
- M-L12 (Revision 2): MCP verb selection reverted to "first token" (the D1 defect).
- M-L13: read-verb precedence removed (any HIGH token anywhere wins).
- M-L14: H-HTTP rule (c) scans the whole segment, including the URL (the D2 defect).
- M-L15: H-CONFIG-MVRM verb set includes `sed -i` (the Edit-style path becomes HIGH).
- M-L16: remote home resolution uses the local home (the D4 defect).
- M-L17: the deny template emits only the first `--target`.
- M-L18: the SessionStart listing ignores the 20-line cap.
- M-L19: H-SERVICE regex widened to `(stop|restart)` (must be killed by the `service nginx restart` → BROAD vector).
- M-L20: H-SERVICE regex `stop` removed (must be killed by the `service fail2ban stop` → HIGH vector).
- M-D7: delete each `HINTS` entry (one mutant per family).

The logic mutants run the relevant suites as a subprocess, with `GOV_DIR` pointed at the mutated temp dir.

**Survival:** every mutant makes ≥ 1 case fail. A mutant that survives is a DEFECT, and the run exits 1.

**Necessity:** for each case, disable it and rerun every mutant. A case that fails under **zero** mutants is **VACUOUS** and the run exits 1. A case that fails under some mutant, but whose removal lets nothing escape, is reported as **REDUNDANT**, which is allowed (skill step 5).

The harness prints a matrix (mutant × killing cases) to `--out`. Proof is the run with exit 0, attached to QA.

## 11. Install, rollback and emergency (REQ-016)

> [!important] Revision 3 (CISO C-1, C-2, H-1, H-2, A-1)
> This section was rewritten. **No root-executed step reads code or data from an agent-writable location.** Root runs only:
> - the installer, after the operator has frozen it into a root-owned path and checked its hash against the reviewed commit;
> - files that the installer itself extracts from that **reviewed git commit**, not the working tree.
>
> After install, emergencies use a root-owned control script that the agent cannot edit.

### 11.0 Scripts and their locations

| Script | Source (agent-writable, git-tracked) | Root-owned copy | Mode |
|---|---|---|---|
| Installer | `/Users/alice/Code/plugins/governance-plugin/scripts/install-change-impact-gate.sh` | `/usr/local/governance-lib/install-change-impact-gate.sh` (The operator copies it there, §11.1 step A) | root:wheel 755 |
| Control script | `/Users/alice/Code/plugins/governance-plugin/scripts/change-impact-ctl.sh` | `/usr/local/governance-lib/change-impact-ctl.sh` (the installer installs it from the reviewed commit) | root:wheel 755 |
| Smoke runner | `change_impact/smoke.py` | never installed; staged and run **as alice** only | n/a |

**Mandatory header for both root scripts** (C-2; a test greps for each line):
```bash
#!/bin/bash
set -euo pipefail
cd /
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export HOME=/var/root
for v in $(/usr/bin/env | /usr/bin/sed -n 's/^\(PYTHON[A-Z_]*\)=.*/\1/p'); do unset "$v"; done
unset BASH_ENV ENV CDPATH GIT_DIR GIT_WORK_TREE GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
umask 022
PY="/usr/bin/python3 -I"
```

Header rules:
- **Absolute binary paths.** Every external binary is called by absolute path: `/bin/cp /bin/mv /bin/rm /bin/mkdir /bin/chmod /bin/ls /usr/sbin/chown /usr/bin/install /usr/bin/shasum /usr/bin/mktemp /usr/bin/stat /usr/bin/sudo /usr/bin/env /usr/bin/git /usr/bin/grep /usr/bin/sed /usr/bin/id /usr/bin/cmp`.
- **Python is always `$PY ... -c '<code>' args`** or `$PY <staged file>`. There is never a `python3 -` heredoc. The `-I` flag removes cwd, the script dir and user site from `sys.path`, and ignores `PYTHON*` env.
- **Static test.** `tests/test_root_scripts.py` fails the build on any of:
  - a bare command word that is not a builtin;
  - `python3 -`;
  - a missing header line;
  - a `/usr/bin/python3` call without `-I`.

### 11.1 First install: exact steps for the operator (C-1)

The hand-off gives the operator `REVIEWED_COMMIT`: the 40-character git commit hash recorded in the CISO and adversarial-review artifacts. All steps run in **Terminal.app**, not in Claude.

**Step A: freeze the installer into a root-owned path.**
```
sudo /usr/bin/install -o root -g wheel -m 755 /Users/alice/Code/plugins/governance-plugin/scripts/install-change-impact-gate.sh /usr/local/governance-lib/install-change-impact-gate.sh
```
You will see `Password:`. Nothing appears as you type. Press Enter once. On success it prints **nothing** and returns to the prompt.

**Step B: hash the frozen copy.**
```
/usr/bin/shasum -a 256 /usr/local/governance-lib/install-change-impact-gate.sh
```
It prints one line: 64 hex characters, two spaces, then the path. Leave it on screen.

**Step C: check the repository, then hash the reviewed version from git (Revision 4, N-D).** Replace REVIEWED_COMMIT with the hash from the hand-off. Before using it, open the reviewer verdict files that the hand-off cites (CISO and adversarial review) and confirm that they name the same 40-character hash.

First:
```
/usr/bin/git -C /Users/alice/Code/plugins/governance-plugin fsck --no-dangling
```
It may print progress lines such as `Checking object directories: 100% …`. If any line begins with `error`, `missing`, `broken` or `bad`, stop and tell Claude "git fsck failed". Otherwise run:
```
/usr/bin/git -C /Users/alice/Code/plugins/governance-plugin --no-replace-objects show REVIEWED_COMMIT:scripts/install-change-impact-gate.sh | /usr/bin/shasum -a 256
```
It prints 64 hex characters, two spaces, then `-`.

**Step D: compare.** The 64-character strings from B and C must be **identical**.
- If they differ, stop. Do not run anything else, and tell Claude "installer hash mismatch".
- If they match, run:
```
sudo /bin/bash /usr/local/governance-lib/install-change-impact-gate.sh REVIEWED_COMMIT
```
It prints:
1. a `STAGED` block with one `sha256  file` line per staged file;
2. a `=== VERIFY ===` block of `PASS …` lines;
3. on success, the last line `INSTALLED from REVIEWED_COMMIT. Emergency: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow`.

On any failure it prints `INSTALL FAILED — reverted: <reason>` and changes nothing.

**Later upgrades** repeat A–D with the new reviewed commit.

### 11.2 Installer behaviour (`install-change-impact-gate.sh <COMMIT>`, root)

1. **Preconditions.**
   - Require `/usr/bin/id -u` = 0, and `COMMIT` must match `^[0-9a-f]{40}$`.
   - Constants: `REPO=/Users/alice/Code/plugins/governance-plugin`, `GOV=/Users/alice/.claude/scripts/governance`, `SETTINGS=/Users/alice/.claude/settings.json`, `LIB=/usr/local/governance-lib`, `SENTINEL=$LIB/change-impact-gate.mode`, `BACKUP=$LIB/settings.json.bak-change-impact` (the backup lives in the root dir, not next to settings).
2. **Path-integrity check (H-2, H-4)** via `$PY -c`, using `lstat` on every component of `GOV`, `dirname(SETTINGS)` and `LIB`.
   - No component may be a symlink.
   - `os.path.realpath(p) == p` for each path.
   - `GOV` and `LIB` must be root-owned, not group- or world-writable.
   - `SETTINGS` must be a regular, root-owned file.

   Any failure: refuse.
3. **Stage, with object re-hashing by root (H-2; Revision 4 N-D).**
   - **Two root-owned directories.**
     - `S=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-stage.XXXXXX)`, mode 0700: raw git output and the candidate.
     - `R=$(/usr/bin/mktemp -d /private/var/tmp/change-impact-run.XXXXXX)`, then `/bin/chmod 755 "$R"`: the **run dir**, which alice can read and execute but not write (N-A/N-I).
     - `trap '/bin/rm -rf "$S" "$R"' EXIT`.
   - **Git as alice, output written by root into `$S`.** `G='/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/git -C '"$REPO"' --no-replace-objects -c core.fsmonitor= -c core.hooksPath=/dev/null'`.
     - Run `$G cat-file commit "$COMMIT" > "$S/obj.commit"`.
     - For each tree and blob on each manifest path, run `$G cat-file tree <sha> > "$S/obj.<sha>"` or `$G cat-file blob <sha> > "$S/obj.<sha>"`. The SHAs are obtained by the root verifier below, not trusted from git.
   - **Root verifier** (`$PY -c '<OBJVERIFY>'`, stdlib `hashlib`/`sys` only, inline in the frozen installer between `# BEGIN OBJVERIFY` and `# END OBJVERIFY`):
     1. `sha1(b"commit %d\0" % len(raw) + raw).hexdigest() == COMMIT`;
     2. parse `tree <sha>` from the raw commit;
     3. for each path component, verify `sha1(b"tree %d\0"…) == sha`, then parse the entries (`<mode> <name>\0<20-byte sha>`) to find the next sha;
     4. verify the final `sha1(b"blob %d\0"…) == sha`;
     5. write the verified blob bytes to `$R/<basename>`.

     Any mismatch → refuse.
   - **Manifest:** `change_impact/change_impact_gate.py`, `change_impact/impact_ledger.py`, `change_impact/change_impact_classifier.py`, `change_impact/build_settings_candidate.py`, `change_impact/smoke.py`, `scripts/change-impact-ctl.sh`.
   - **Live settings read (N-B)** in `$PY -c '<SAFEIO>'`:
     - `fd = os.open(SETTINGS, O_RDONLY|O_NOFOLLOW)`, opened relative to a dir fd from `open_dir_nofollow(dirname)`;
     - `os.fstat(fd)` must show a regular file with `st_uid == 0`;
     - the bytes are read from that fd and written to `$R/settings.live.json` via the same safe-write helper (mode 0644).
   - **Files in `$R`:** root:wheel, mode 0644. Refuse empty, symlinked or non-regular files.
   - Print `STAGED` and then `/usr/bin/shasum -a 256` for each file in `$R`.
4. **Validate the staged copies.**
   - `$PY -c 'import sys;compile(open(sys.argv[1],"rb").read(),sys.argv[1],"exec")' f` for each `.py` file in `$R`.
   - `/bin/bash -n "$R/change-impact-ctl.sh"`.
5. **Build the candidate as alice; validate it as root (N-C).**
   - **Build:** `/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/build_settings_candidate.py" --in "$R/settings.live.json" --out - > "$S/settings.candidate.json"`. Root never executes `build_settings_candidate.py`.
   - **Validate:** `$PY -c '<VALIDATOR>' "$R/settings.live.json" "$S/settings.candidate.json"`. The validator code is **inline in the hash-frozen installer**, between `# BEGIN VALIDATOR` and `# END VALIDATOR`. It imports only `json` and `sys`, and never anything agent-authored. It checks:
     - valid JSON;
     - exactly one `--pre` entry (PreToolUse, §1.1 matcher, timeout 10), one `--stop` (Stop, 30) and one `--session-start` (SessionStart, 10);
     - every command begins with `/usr/bin/python3 -I /Users/alice/.claude/scripts/governance/change_impact_gate.py`;
     - `env.CHANGE_IMPACT_GATE_MODE == "live"`;
     - with those removed, the candidate deep-equals the live settings.
6. **Pre-install smoke as alice, from the root-owned run dir (H-1, N-A).**
   - Root **never writes into an agent-owned dir.** The only user-owned dir is the test home: `U=$(/usr/bin/sudo -u alice /usr/bin/mktemp -d)`. It is created and written only by alice.
   - Run: `/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin CHANGE_IMPACT_TEST_HOME="$U" /usr/bin/python3 -I "$R/smoke.py" --gov "$R" --full`.
   - The gate in `$R` runs in test mode because it is not at the installed path (§16 R4-H3).

   Every one of the 11 smoke tests (§11.4) must print PASS.
7. **Backup** (rewritten on every run, §19.14): safe-write `$R/settings.live.json` to `$BACKUP` at mode 0600. `restore_previous` puts it back on a failure.
8. **Install via the safe-write helper (H-2, N-B).** Every install goes through `safe_install(src, dst, mode)` in `<SAFEIO>`, which `$PY -c` runs as root:
   1. Open the destination dir with `open_dir_nofollow(dirname(dst))`. This walks from `/`, opening each component with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW` relative to the previous fd.
   2. `fd = os.open(tmpname, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0o600, dir_fd=dfd)`. tmpname is `.ci-install.<16 random hex>`.
   3. Write the bytes, `os.fsync(fd)`, `os.fchown(fd, 0, 0)`, `os.fchmod(fd, mode)`, close.
   4. `os.replace(tmpname, basename, src_dir_fd=dfd, dst_dir_fd=dfd)`.
   5. `os.stat(basename, dir_fd=dfd, follow_symlinks=False)` must show a regular file with uid 0 and the right mode. Re-read it with `O_NOFOLLOW` and compare the bytes.
   6. On any mismatch, restore the previous content (held in memory, or `$BACKUP` for settings) through the same helper, and fail.

   Targets: the three `.py` files into `GOV` (0644), `change-impact-ctl.sh` into `LIB` (0755), and the candidate into `SETTINGS` (0644).

   `SAFEIO` is identical in the installer and in `change-impact-ctl.sh`; a test byte-compares the two marked blocks. After installing, `/bin/rm -rf "$GOV/__pycache__"`.
9. **Go live:** `/bin/rm -f "$SENTINEL"`.
10. **VERIFY**, printing a `PASS` or `FAIL` line for each check:
    - (a) the installed files are root wheel, with the expected modes, checked with `lstat` in `$PY`;
    - (b) the bytes match `$R` (`/usr/bin/cmp`);
    - (c) the settings entries: three present, exactly one of each, each with `-I`;
    - (d) **installed-path smoke, as alice, run from the root-owned copy (N-I):** `/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --installed-subset`. This runs smoke tests 1, 2, 3 and 11, which write only shadow rows, under session id `change-impact-smoke-<epoch>`; the SessionStart cross-check ignores that prefix;
    - (e) **latency, as alice:** 20 runs of a benign Bash payload against `$GOV`; FAIL if p95 ≥ 100 ms.
11. **On any FAIL in steps 4–10:** restore the state the run started from (`restore_previous`, §19.14), print `INSTALL FAILED — reverted: <reason>`, and exit 1. (An earlier revision named `change-impact-ctl.sh --revert --from-installer`; no such option exists and ctl rejects any argument after `--revert`.)
12. **Success:** print the line given in §11.1.

`install-change-impact-gate.sh --check` is the only non-root mode. It is for the builder (T15): it runs steps 3–6 against the **working tree** instead of a commit, into a user mktemp dir. It refuses to run as root.

### 11.3 Control script `/usr/local/governance-lib/change-impact-ctl.sh` (root, 755)

It has the same hardened header. Every mode requires uid 0, except `--status`, which works for any user.

| Mode | Action | Prints |
|---|---|---|
| `--status` | Reads the sentinel, the settings hook entries, the installed file hashes and the owners | `MODE: live` or `MODE: shadow (sentinel present)`; `HOOKS: n/3 registered`; one `sha256  path` line per installed file; `OWNERS: ok` or the offending path |
| `--shadow` | Checks that `$LIB` is root-owned and not group/world-writable (L-3); writes the sentinel with `<SAFEIO>` `safe_install` (root:wheel 0644; Revision 4 N-B) | `MODE: shadow — the gate now logs only. Takes effect on the next tool call. Return with: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --live` |
| `--live` | `/bin/rm -f "$SENTINEL"` | `MODE: live — the gate denies and blocks again from the next tool call.` |
| `--revert` | Runs the §11.2 step 2 path-integrity check. `$PY -c '<SAFEIO>+<filter>'` reads `SETTINGS` with `O_NOFOLLOW`, then `fstat` (regular, uid 0). It removes every hook whose command contains `change_impact_gate.py` and the env key, drops any matcher block left with no hooks, and validates the JSON. It installs the result with `safe_install` (root:wheel 644), which does the post-rename `lstat` and byte comparison and restores on mismatch (Revision 4 N-B). `rm -f` the three gate files in `GOV` and the sentinel. Keeps itself and the installer copy, so `--status` still works. | `REVERTED — change-impact hooks removed; ledgers and shadow logs kept under ~/.claude/state/.`, then `VERIFY: change_impact_gate references in settings: 0` |

Settings changes take effect at the next event in running sessions (verified against Claude Code). SessionStart hooks only take effect for new sessions.

### 11.4 Canned-payload smoke tests (`smoke.py`, always run as alice)

Each test prints `PASS <name>` or `FAIL <name>: <detail>`. With `--full` (a user-owned copy in test mode) state goes to `CHANGE_IMPACT_TEST_HOME`. With `--installed-subset`, only tests 1, 2, 3 and 11 run.
1. `read_tool`: `{"tool_name":"Read",...}` → empty stdout.
2. `benign_bash`: `ls -la` → empty stdout.
3. `high_deny`: `launchctl bootout gui/501/com.example.change-impact-smoke` → stdout contains `"permissionDecision": "deny"` and `CHANGE-IMPACT GATE`.
4. `ledger_cli_passes_gate`: the standalone `add` line (session `smoke-session`, target `launchd:local:com.example.change-impact-smoke`, valid filler text, `--none-reason`) → gate stdout is empty.
5. `ledger_add`: run that CLI line with HOME=$T → exit 0.
6. `retry_allowed`: payload 3 again → empty stdout.
7. `stop_block`: write a ledger with one planned dependent; run a Stop payload with a minimal transcript → `"decision": "block"` and `CHANGE-IMPACT LEDGER OPEN`.
8. `stop_once`: the same, plus `stop_hook_active: true` and a transcript whose last user entry is `isMeta` Stop feedback carrying the signature → `{}`.
9. `session_start_lists`: with the ledger from test 7 present, a SessionStart payload → stdout contains `"hookEventName": "SessionStart"` and `CHANGE-IMPACT: 1 open`.
10. `session_start_quiet`: with an empty ledger dir → empty stdout.
11. `multi_target_deny`: `docker stop smoke-web-1 smoke-db-1` → the deny reason contains `--target docker:local:smoke-web-1 --target docker:local:smoke-db-1` (smoke.py; see §19.12).

### 11.5 If the gate locks up a session: exact steps for the operator (A-1)

The gate can only *deny* single tool calls, and it blocks the turn end once per turn chain. It cannot loop. Every step below runs in **Terminal.app** and needs no Claude session.

1. *(Optional)* In the Claude session, type: `the change-impact gate is blocking wrongly; stop and tell me the trigger id`. The agent replies with an id such as `H-FILE-DOTENV`. Skip this if the session is unresponsive.
2. In Terminal.app, run:
   ```
   sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow
   ```
   You will see `Password:`. Nothing appears as you type. Press Enter once. On success it prints `MODE: shadow — the gate now logs only. Takes effect on the next tool call. …`.
3. Go back to the Claude session and tell it to retry. The next tool call is not blocked, and no restart is needed.
4. To turn enforcement back on, run the same command with `--live` in place of `--shadow`. It prints `MODE: live — …`.
5. To remove the gate entirely, run it with `--revert`. It prints `REVERTED — …` and then `VERIFY: change_impact_gate references in settings: 0`. The removal takes effect from the next tool call in running sessions.
6. To check the state at any time, without sudo, run `/bin/bash /usr/local/governance-lib/change-impact-ctl.sh --status`. It prints the `MODE:`, `HOOKS:` and `OWNERS:` lines.
7. **Fallback if the control script is missing or broken (Revision 4, N-I).** Step 2 printed `No such file or directory` or an error. Type this instead:
   ```
   sudo /bin/sh -c 'umask 022; /bin/echo shadow > /usr/local/governance-lib/change-impact-gate.mode'
   ```
   You will see `Password:`, unless sudo already has a cached password. On success it prints **nothing**. Confirm with:
   ```
   /bin/cat /usr/local/governance-lib/change-impact-gate.mode
   ```
   It prints `shadow`. The file is root-owned in a root-owned dir, so the gate trusts it. To return to live: `sudo /bin/rm -f /usr/local/governance-lib/change-impact-gate.mode`, which prints nothing.

## 12. The rule text for the agent's instruction file (REQ-014)

The gate enforces a rule the agent should also be told. Add this text, or your own wording of it, to the instruction file your agents read (for Claude Code, `CLAUDE.md`):

```markdown
### Every Change Carries a Downstream-Impact Ledger
- **HOOK-ENFORCED.** `governance/change_impact_gate.py` DENIES high-confidence changes — SSH keys/sshd, Claude settings/hooks, launchd/systemd/cron, dotenv and credential files, `launchctl bootout|unload|disable`, `systemctl stop|disable|mask`, `docker stop|rm` / `compose down`, csf/iptables/nft/ipset/fail2ban, account changes, HTTP PATCH/DELETE or `status: archived|paused`, mutating infra MCP tools — locally or over ssh, until `impact_ledger.py add` records the target, how dependents were searched, and each dependent (or why there are none). The deny message carries the exact command; run it as its own Bash call.
- **SessionStart** lists every open ledger item from earlier sessions as background. Claude reminds the operator in one line that unfinished work exists outside the current project and lets them choose whether to hear more; it does not pull that backlog into the current task.
- **Stop hook** blocks the turn end (once per chain, re-checked every turn) while any dependent is `planned`. Each dependent ends `verified` (command + real output, checked against the transcript), `accepted_by_operator` (the operator's verbatim words, checked against their messages), or `carried_forward` (a note in the notes vault that exists and names it).
- Never route around it — editing the ledger file directly is denied. If a denial is wrong, tell the operator the trigger id.
- Emergency (Terminal.app, no Claude needed): `sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow` — immediate, no restart; `--live` restores; `--status` shows state. That script is root-owned; never edit or run the repo copy as root.
- Never rename, move or delete `~/.claude`, `~/.claude/settings*.json` or `~/.claude/scripts/governance`; this is denied outright (TAMPER) and cannot be covered by a ledger entry.
- **Why.** One changed key, port or config file can silently break the services that depend on it, and nobody notices until much later.
```

**Notes-vault mirror (REQ-015, optional):** a deployment may keep a copy of this spec in its notes vault. If it does, re-sync the copy whenever this spec changes.

## 13. This change's own downstream-impact ledger

Installing this gate changes every Claude session of the governed account on the workstation where it is installed. Every dependent starts **planned**, and the installer moves each one to its final state with evidence in the install hand-off. Rows name only the shipped guards; a deployment adds rows for its own hooks.

| # | Dependent | Impact | Action | Verification |
|---|---|---|---|---|
| 1 | Every new interactive Claude session on the workstation | HIGH calls denied until a ledger entry exists; adds about 20–30 ms per Bash/Edit/Write/mcp call | fix: replay thresholds (§9.2) and the perf budget | `report.md` thresholds met; `test_perf.py` p95 < 50 ms; install latency line |
| 2 | Claude sessions already running at install time (including the installing session and its subagents) | **Immediate.** Per-event hooks are re-read on every event (verified 2026-08-21), so their next HIGH call is denied and their next turn end is checked. The SessionStart listing does not run for them. | fix: the hand-off warns that in-flight work hits the gate at once | In a session started before install, have the agent run the canary `launchctl bootout gui/501/com.example.change-impact-smoke` (a non-existent label). Expect a deny plus a `denied` shadow row. Do **not** run the real command afterwards. |
| 3 | Subagents and conductor builder agents | Denied on HIGH; their planned dependents roll up to the parent ledger and block the parent's Stop | fix: §3.4 `ledger_key`, verified by V-1 | V-1 output plus the `test_gate_pre` subagent case |
| 4 | Conductor workflows that edit project `.env`, compose files or `.claude/settings*.json` | New friction: each such edit needs a ledger entry | accepted_by_operator (Revision 2: enforce from day one, no project `.env` exemption). The installer records the operator's own confirmation in the hand-off | the operator's quote from the install hand-off, recorded here |
| 7 | Claude sessions on the servers (`root` and service accounts) | None unless settings or governance are synced to them | fix: verify | `ssh <host> "grep -l change_impact_gate /root/.claude/settings.json <service home>/.claude/settings.json 2>/dev/null; echo rc=\$?"` → no files listed |
| 8 | Other workstations' Claude sessions | None unless `~/.claude` is synced | fix: verify | `ssh <workstation> 'grep -c change_impact_gate ~/.claude/settings.json'` → 0, or the file is absent |
| 9 | destructive_action_guard overlap (docker rm, curl -X DELETE, gh api DELETE) | Two separate denials; the agent must satisfy both | fix: the deny message names the other guard; the `CONFIRMED_DESTRUCTIVE=1` prefix does not change target extraction | `test_classifier` case: `CONFIRMED_DESTRUCTIVE=1 docker rm x` gives target `docker:local:x` |
| 12 | estate_constraint_gate (firewall calls of an infrastructure MCP) and credential_write_guard (.env) | Independent denials on the same calls | accepted overlap | `test_classifier`: `mcp__hostinger-mcp__VPS_syncFirewallV1` is HIGH (sync) |
| 13 | Stop-gate chain (completion_claim, dead_end, open_ended) | Our block feedback lands in the transcript; each gate's own-signature walk must not mistake it for theirs | fix: a unique signature | `tests/test_stop_chain.py` style case: `own_block_in_chain(entries_with_our_feedback, ["DEAD END. You are ending the turn"])` is False |
| 14 | `~/.claude/state` growth | New dirs `impact-ledgers/` and `change-impact-shadow/` | fix: pruning (§3.1, §9.1) | `test_ledger` prune case; `ls ~/.claude/state/impact-ledgers \| wc -l` a week after install |
| 15 | Root-owned `~/.claude/settings.json` | Exactly 3 hooks (PreToolUse, Stop, SessionStart) and 1 env key added | fix: the deep-equal check in the install script | Install VERIFY block output |
| 16 | `/usr/local/governance-lib` (sentinel dir) | A new optional file appears only on `--shadow` | fix: verify ownership | `ls -ld /usr/local/governance-lib` → root wheel |
| 17 | The operator's Terminal | None (REQ-010) | fix: verify V-2 for `!` bash mode | V-2 result in the hand-off |
| 18 | Project `.claude/settings.local.json` edits by agents | Now HIGH | accepted: intended, because it closes the SKIP_HEADLESS and env-override gaming path | `test_classifier` case for `/Users/alice/Code/x/.claude/settings.local.json` |
| 19 | The other SessionStart hooks of the deployment | One more SessionStart command, ≤ 60 ms, plus up to 4 KB of additionalContext when items are open. Sessions open with a one-line reminder that unfinished work exists outside the current project (details only if the operator asks) until those items are resolved | fix: output bounded to 20 lines; nothing printed when there are no items; fail-open | `test_gate_session_start.py`; in a new session after install, with one canary planned item, the first reply mentions it; after `update --state verified`, the next new session prints nothing |
| 20 | Agents using CronCreate/CronDelete/RemoteTrigger/ScheduleWakeup | One extra hook process per call (BROAD log only, never denied) | fix: shadow-only by design | `test_gate_pre`: a CronCreate payload gives empty stdout and a `broad_logged` row |
| 21 | Compose workflows (`docker compose up --force-recreate/--remove-orphans`, `compose rm`), `service x stop` and `pm2 stop/delete/kill` users, daemon kills | Now denied without a ledger. `service x restart` and `systemctl restart` are **not** denied (BROAD, shadow-logged) | accepted_by_operator (orchestrator relay of A1/A2; verbatim to be captured at hand-off as in row 4) | the operator's quote from the hand-off |
| 22 | Governance hooks as a whole, if project-level settings can disable or override user hooks (V-6) | If V-6 confirms it, a project `.claude/settings*.json` could switch off every governance gate. Agent writes of `disableAllHooks` are now TAMPER, but hand-made or pre-existing project files are not prevented. | **carried_forward**, unless V-6 shows no override (then **verified**). Moving all governance hooks to `/Library/Application Support/ClaudeCode/managed-settings.json` touches every gate and is out of scope here. Note: this spec's §17, line `- [ ] Managed-settings migration for governance hooks (V-6)` | V-6 check in `docs/verification.md` (section 1). If carried forward, the §17 checkbox exists (`grep -c '\- \[ \] Managed-settings migration' change_impact/docs/spec.md` ≥ 1) |
| 23 | `/usr/local/governance-lib` (Revision 3): now holds `change-impact-ctl.sh` (755), the frozen installer (755), the settings backup (600) and the optional sentinel | New root-owned files in the PyYAML lib dir. `estate_constraint_gate`'s `PYTHONPATH=/usr/local/governance-lib` now also sees these files, but none is a `.py` module, so imports are unaffected | fix: verify | `ls -l /usr/local/governance-lib`: all root wheel, with no `.py` files added; `PYTHONPATH=/usr/local/governance-lib /usr/bin/python3 -c "import yaml"` still works. This deliberately omits `-I`, matching the estate gate's own command, because `-I` would ignore PYTHONPATH. |
| 24 | the operator's install and emergency procedures (Revision 3) | Install now needs the four §11.1 steps plus `REVIEWED_COMMIT`, and since Revision 4 also `git fsck` and a check of the verdict files; emergencies use the root ctl path, with the §11.5 step 7 sentinel fallback. Older notes that cite `install-change-impact-gate.sh --shadow` are wrong | fix: §11.1/§11.5 and the §12 rule text updated; the hand-off quotes them verbatim | `grep -rn 'install-change-impact-gate.sh --shadow'` over the spec, the instruction file and any vault mirror returns nothing |
| 26 | Trust in `REVIEWED_COMMIT` (Revision 4, N-D) | The hash reaches the operator through an agent-written hand-off, and the reviewer verdict files are agent-produced | accepted_by_operator: the residual is stated in §16b R4-ND, and the operator's acceptance is captured at the install hand-off | the operator's quote from the hand-off, plus `git fsck` and the OBJVERIFY `PASS` lines in the install output |
| 27 | `/private/var/tmp` (Revision 4) | Two transient root dirs per install, `change-impact-stage.*` (0700) and `change-impact-run.*` (0755), removed by trap | fix: `trap` cleanup | After install, `/bin/ls -d /private/var/tmp/change-impact-*` reports "No such file or directory" |
| 25 | `change_impact_gate.py` fail-closed path (H-8) | Large or odd commands containing a HIGH keyword are denied as `H-UNCLASSIFIABLE` (coverable) when classification fails | fix: fuzz test plus replay measurement of the `H-UNCLASSIFIABLE` rate (target 0 on the real corpus) | Replay `report.md` shows the `H-UNCLASSIFIABLE` count |

**Pre-install verifications** (results go in the hand-off):
- **V-1:** do subagent transcripts carry the parent's `sessionId`, and what is their path layout? Run `f=$(find ~/.claude/projects -path '*/subagents/*.jsonl' -mtime -7 | head -1); echo "$f"; head -1 "$f" | /usr/bin/jq -r .sessionId`, then compare with the uuid directory in `$f`. After install, confirm with the shadow-log `session_id` and `agent_id` of a subagent's BROAD hit.
- **V-2:** in a fresh session after install, type `!chmod 644 /Users/alice/Code/plugins/governance-plugin/change_impact/README-canary.txt` (B-PERMS). A shadow row means `!` commands pass through hooks.
- **V-3:** extract one real AskUserQuestion tool_result:
  ```
  grep -l '"AskUserQuestion"' ~/.claude/projects/*/*.jsonl | head -1
  ```
  Then pull out the matching tool_result entry. Mask the text and save it as `tests/fixtures/ask_user_question_result.json`. Note whether `toolUseResult.answers` exists.
- **V-4:** for each rate-limiting hook the deployment runs, find where it records a call relative to this gate's deny decision (`docs/verification.md`, V-4).
- **V-5:** `printenv CLAUDE_CODE_ENTRYPOINT` inside a `claude -p` Bash call and inside an interactive one.

## 14. REQ → section traceability

| REQ | Sections | Proof |
|---|---|---|
| REQ-001 HIGH triggers deny unless covered | 2.2 (D4 home resolution), 2.3 (D3 H-CONFIG-MVRM), 2.5, 2.6 (D2 HTTP body-only, A1 compose, A2 service/pm2/daemon kill), 3.5, 6 | test_classifier (Revision 2 additions), test_gate_pre |
| REQ-002 Bash/Edit/Write/MultiEdit/mcp | 1.1 matcher, 2.4 (D1 first-verb rule plus vector table), 2.5 | test_classifier (per tool, MCP vectors) |
| REQ-003 BROAD shadow-only | 2.4 (O3 scheduling tools), 2.7 (B-CODE-HTTP, plain compose up plus promotion criterion), 6.1, 9.1 | test_gate_pre (broad → no deny, plus a row) |
| REQ-004 ledger path and schema | 3.1, 3.2, 3.3, 3.4 | test_ledger |
| REQ-005 carried_forward needs an Obsidian note | 3.3, 7.3 | test_ledger, test_gate_stop |
| REQ-006 CLI add/update/list/close | 4 | test_ledger CLI cases |
| REQ-007 Stop gate, stop_hook_active, once per chain (plus cross-session visibility: "nothing left silently broken") | 7.1–7.3, 7.4 (SessionStart listing) | test_gate_stop, test_gate_session_start |
| REQ-008 headless agents (a separate unprivileged agent account, excluded by the managed uid guard; no env skip since R5-T3) | 8.2, 19.12, 13 row 6 | test_gate_stop::headless_env_never_skips_stop |
| REQ-009 deny message gives the CLI invocation | 6.2 (`--target` repeated per target), 6.2.1 (hints), 6.3 | deadlock test, multi-target deny test, smoke 11 |
| REQ-010 never blocks the operator's shell | 6.4, 13 row 17, V-2 | V-2 |
| REQ-011 positive and negative controls per trigger | 2.6, 2.7, 2.8, 10 | test_classifier |
| REQ-012 FP measurement via replay | 9.2 | report.md, labels scored |
| REQ-013 mutation vacuity | 10.1 | test_mutation_vacuity exit 0 |
| REQ-014 rule text for the agent's instruction file | 12 | the §12 text is in the instruction file |
| REQ-015 notes-vault mirror (optional) | header, 12 | the copy exists in the vault, when one is kept |
| REQ-016 py3.9, stdlib, root install, --revert | 1, 1.1 (3 hook entries, `-I`), 11.0–11.5 (Revision 3: reviewed-commit staging, root ctl, hardened scripts), 16 C-1/C-2/H-1/H-2/H-3/L-2/L-3 | test_py39 (AST plus import probe), test_root_scripts, test_build_settings_candidate, install VERIFY, ctl `--status` |
| REQ-017 subscription-only, no network | 16 L-2 (AST scan), 9.2 offline | test_py39 AST scan |
| Revision 3 hardening, cross-cutting (supports REQ-001/004/005/007/009) | 16 H-4, H-5, H-6, H-7, H-8, M-1 to M-7, L-1, N-1 | The tests and mutants listed per item in §16 |
| Revision 4 install-boundary and precision (supports REQ-016, REQ-001, REQ-012) | 11.1 step C, 11.2 steps 3–11, 11.3, 11.5 step 7; 16b R4-NA, NB, NC, ND, NE, NF, NG, NH, H3, H1, A1 | test_root_scripts (R4-NA/NC/H1 statics, the SAFEIO byte-compare), the SAFEIO and OBJVERIFY harness tests, test_emergency_docs, test_classifier (NE/NG/NH/NF vectors), the replay TAMPER 0-FP report; mutants M-NA, M-NB-a–c, M-NC-a–c, M-ND-a–c, M-NE, M-NF-a–c, M-NG, M-NH, M-H3c (redefined), M-H1, M-A1 |

## 15. Builder task list (TDD order)

Each task writes the failing tests first, then the code, then runs `tests/run_all.sh`. Commit after each task with explicit pathspecs.

1. **T0 Pre-verification:** V-1, V-3, V-4, V-5; the subagent transcript layout. Save fixtures. The checks are described in `docs/verification.md` (section 1).
2. **T1 Scaffolding:** `tests/run_all.sh`, `test_py39.py` (red on missing files), empty modules with the `__future__` header.
3. **T2 Paths:** normalisation, the **home-resolution rule** (local `~`, `~user`, remote user and home table, unknown → literal; D4), scratch exemption, the §2.3 classes including H-CONFIG-MVRM, TAMPER paths; Edit/Write/NotebookEdit classification (config paths stay BROAD).
4. **T3 Bash infrastructure:** `build_scan_text` (data and code heredocs, DATA_HEAD masking), `all_segments_read_only`, `protected_redirect` (including the `>` vs `>>` H-CONFIG-MVRM split), `is_standalone_ledger_cli`, ssh host attribution with the alias map **and remote user extraction**, the `--help` drop.
5. **T4 Bash HIGH families,** one at a time with their §2.6 controls: LAUNCHCTL → SYSTEMCTL → **SERVICE** → **PM2** → **KILL-DAEMON** → CRONTAB → DOCKER → COMPOSE (including the A1 `up` flags and `rm`) → FIREWALL → ACCOUNT → PERMS → HTTP (body-only rule (c) with the D2 negatives first) → path_write_hits (plus H-CONFIG-MVRM) → NETBIRD → KEYCHAIN → SSHCOPYID → TAMPER. Add each family's `HINTS` entry with it.
6. **T5 MCP classification** (§2.4): write the D1 vector table as failing tests **first**, then the tokeniser (both camelCase boundaries, `v\d+` drop), first-verb selection, read precedence, the GitHub override and exclusions. Then the scheduling tools as B-SCHED-TOOL.
7. **T6 BROAD catalogue** (§2.7, including B-CODE-HTTP, B-SYSTEMD-SVC, B-SCHED-TOOL and plain `compose up`) and the full §2.8 negative corpus.
8. **T7 Ledger library:** schema, `validate_entry`, pattern validator, atomic I/O, lock, corrupt handling, prune, `covered()`, `ledger_key()`.
9. **T8 CLI** (§4) with every exit code.
10. **T9 Gate `--pre`** (§6): deny template with `{target_lines}`, `{target_args}` (one `--target` per uncovered target; the multi-target deadlock test) and `{hints}`; deadlock test; modes (`resolve_mode` with injected paths); application recording; shadow log; fail-open; scheduling tools → broad row.
11. **T10 Gate `--stop`** (§7.1–7.3): transcript readers, genuine-the operator and AskUserQuestion extraction (V-3 fixture), evidence checks, the chain guard, headless, shadow.
11a. **T10b Gate `--session-start`** (§7.4): `test_gate_session_start.py` first, then the implementation (bounded scan, newest first, 20-line cap, 4 KB cap, fail-open).
12. **T11 `test_perf.py`.** Optimise (lazy imports, precompiled combined regexes) until the budgets pass.
13. **T12 `shadow_replay.py`:** run it on the real corpus, hand-label `labels.csv`, score it, narrow or demote classes until §9.2 passes. Put `report.md` and the scored labels in the scratch dir and quote the summary in the hand-off.
14. **T13 Mutation-vacuity harness** (§10.1). Iterate until survival and necessity both exit 0.
15. **T14 `build_settings_candidate.py`** and its test (three hook entries: PreToolUse with the Revision 2 matcher, Stop, SessionStart, plus the env key).
16. **T15 Root scripts** (Revision 3): write `tests/test_root_scripts.py` first (C-2 header, absolute paths, `-I`, no `python3 -`), then the installer (§11.2) and `change-impact-ctl.sh` (§11.3) and `smoke.py` (§11.4). Run `install-change-impact-gate.sh --check` as the user against the working tree: all 11 smoke tests must PASS. Test ctl `--revert`'s filter function on a copy of the settings, run as the user with an injected path: all three hook entries are removed and the result deep-equals the pre-install settings.
17. **T16 Docs:** the §12 rule text, the optional vault mirror, and the §13 ledger state updates.
18. **T17 Hand-off to the operator:** commit everything, get the CISO and adversarial review to record `REVIEWED_COMMIT`, and give the operator the §11.1 steps A–D verbatim, with the commit hash filled in and the expected on-screen output.
19. **T18 Live proof in a fresh session:** canary file `/Users/alice/Code/plugins/governance-plugin/change_impact/canary/.env`.
    - Edit it → denied.
    - Run the standalone `add` with a planned dependent → retry the edit → allowed.
    - End the turn → Stop blocks with the signature.
    - `update … --state verified` using `/usr/bin/shasum -a 256 <canary>/.env` and an excerpt of its output → the next Stop passes. (A `cat` of the canary would fail H-6, because the file's content already appears in the Edit tool_use input.)
    - Before verifying, open a second new session: its SessionStart context lists the canary's planned item (§13 row 19). After verifying, a third new session prints nothing.
    - Also V-2, plus the §13 rows 2, 5, 7 and 8 checks.
    - Close the §13 ledger rows with evidence.

**Revision 3 tasks.** Each one is written test-first and slotted in at the position named. Every test and mutant is listed in §16.
- **R3-T0** (with T0): V-6 (disableAllHooks precedence and managed settings).
- **R3-T1** (with T1): the L-2 AST scan replaces the import list in `test_py39.py`, plus a runtime import probe. Import every runtime module under `/usr/bin/python3 -I` and require no stderr, because py_compile alone missed a PEP 604 TypeError on 2026-09-11 (memory).
- **R3-T2** (with T2): M-2 realpath/normpath dual classification and realpath-only scratch; H-4 TAMPER paths and the `disableAllHooks` content rule; the M-1 glob/variable `.claude/` rule.
- **R3-T3** (with T3): the H-8 linear regexes, never-raising tokeniser, size caps and keyword fail-closed rule; `test_fuzz.py`; curl attached forms (§16 N-1).
- **R3-T4** (after T6): H-5 script-content scanning for Write/Edit/MultiEdit/NotebookEdit and script-target data heredocs; M-4 verb additions, no-verb INFRA → BROAD, and MCP `command`/`cmd`/`script`/`code` args through the Bash catalogue.
- **R3-T5** (with T7/T8): O_NOFOLLOW plus owner-checked ledger I/O (M-1); M-5 checklist rule; L-1 search-quality and abandonment cross-check; M-7 secret masking in all CLI output.
- **R3-T6** (with T9): H-3 home from `pwd`, root-owned trust checks, test mode only for a non-root-owned gate file; poisoned HOME/PYTHONPATH tests.
- **R3-T7** (with T10): H-6 evidence pairing by tool_use_id; M-3 genuine-text exclusions and the quote-newer-than-dependent rule; the H-7 256 MiB streaming reader and unverifiable block with the ledger-stamp loop guard; M-6 `last_stop_check` stamping.
- **R3-T8** (with T10b): M-1 shadow-denial cross-check, M-5 unchecked carried_forward items, and M-6 post-check changes in the SessionStart listing; all output masked (M-7).
- **R3-T9** (with T12): include `S:*`, `M:*` and the new BROAD classes in replay; replay out dir 0700.
- **R3-T10** (with T13): every Revision 3 mutant in §16.

**Revision 4 tasks** (test-first, slotted in as named):
- **R4-T1** (with R3-T2/T3): the R4-NE TAMPER narrowing, R4-NH equality-or-ancestor, R4-NG `.py` file-API clause and R4-NF keyword boundaries, class targets and the script-only cap, each with its vectors.
- **R4-T2** (with T9/T10b): the R4-NF deny-text addition and SessionStart 24 h count; R4-H3 test-mode rule.
- **R4-T3** (with T12): replay per-class TAMPER and `H-UNCLASSIFIABLE` reporting; hand-label every TAMPER hit; 0 FP before install.
- **R4-T4** (with T15, **before** writing the installer body): extend `test_root_scripts.py` with the R4-NA static and symlink-plant tests, R4-NC static and AST tests, the R4-H1 prefix assertion and the SAFEIO byte-compare. Write `tests/test_safeio.py` (R4-NB cases 1–5), `tests/test_objverify.py` (R4-ND fixture repo) and `tests/test_emergency_docs.py` (R4-A1).
- **R4-T5** (with T15): implement the `SAFEIO`, `OBJVERIFY` and `VALIDATOR` blocks and the `$R` run dir in the installer and ctl until the R4-T4 tests pass. Then run `--check`.
- **R4-T6** (with T13): mutants M-NA, M-NB-a–c, M-NC-a–c, M-ND-a–c, M-NE, M-NF-a–c, M-NG, M-NH, M-H3c (redefined), M-H1 and M-A1 join the survival and necessity runs.
- **R4-T7** (with T17): the hand-off cites the reviewer verdict file paths that name `REVIEWED_COMMIT`, and quotes the §11.1 steps A–D, including `git fsck`.

## 16. Revision 3: CISO conditions (normative; overrides earlier sections where they conflict)

Each item lists its rule, its tests (T) and its mutants (M). Every mutant must be killed (§10.1 survival), and every new test must kill at least one mutant (necessity).

### C-1 / C-2 / H-1 / H-2: root scripts
See §11.0–§11.5.
- **T:**
  - `test_root_scripts.py` checks the header lines, the absolute-path rule, `-I` on every python call, no `python3 -`, and that `--check` refuses uid 0.
  - The installer's staging refuses a symlinked or empty staged file. This is tested via `--check` with a temp tree containing a symlink.
  - The candidate validator rejects an extra non-change-impact edit and rejects a hook command without `-I`. This is unit-tested by running the validator code from the script, extracted into `build_settings_candidate.validate()`, which the script calls; the script and the test share it.
  - The ctl `--revert` filter is round-trip tested.
- **M:**
  - M-C1: the validator's deep-equal check is removed. The extra-edit case must fail.
  - M-C2: `cd /` is removed from the header (`test_root_scripts`).
  - M-H2: the symlink refusal is removed.

### H-3: interpreter isolation and home derivation
- All three hook commands are `/usr/bin/python3 -I …` (§1.1).
- `-I` drops the script dir from `sys.path`, so the gate keeps the explicit `sys.path.insert(0, dirname(abspath(__file__)))`, which is safe because the dir is root-owned.
- **Home.** `HOME_DIR = pwd.getpwuid(os.getuid()).pw_dir`. `$HOME` is never read. Every path built from `Path.home()` in §§3, 7, 8 and 9 uses `HOME_DIR` instead.
- **Trust.** The settings file (for MODE) and the sentinel are trusted only when `st_uid == 0` and they are not group- or world-writable. The sentinel's parent dir must also be root-owned and not group/world-writable (L-3). When untrusted, the mode is `live` (shadow is never entered from an untrusted source).
- **Test mode.** `TEST_MODE = os.stat(__file__).st_uid != 0` (a gate running from a user-owned source copy). Only in test mode is `CHANGE_IMPACT_TEST_HOME` honoured, as the replacement for `HOME_DIR`. Only in test mode are the root-ownership trust checks skipped, and then only when `CHANGE_IMPACT_TEST_TRUST_ANY=1`. An installed, root-owned gate ignores both variables.
- **T:**
  - With `HOME=/tmp/evil` holding a settings file whose MODE is shadow, the gate stays live, run against a root-owned-simulated file via an injected `owner_uid` stub in the unit test.
  - With `PYTHONPATH=/tmp/evil` containing a `text_masking.py` that writes a canary file on import, the gate runs and the canary is **not** created.
  - With `CHANGE_IMPACT_TEST_HOME` set and the gate file reported as root-owned (stubbed `os.stat`), the variable is ignored.
  - The installed-path smoke (§11.2 step 10d) runs with `env -i`.
- **M:**
  - M-H3a: the home is read from `os.environ["HOME"]`.
  - M-H3b: the `st_uid` check on settings is dropped.
  - M-H3c: test mode is honoured regardless of the file owner.

### H-4: governance-surface tamper → TAMPER (never ledger-coverable)
Decision: **TAMPER deny**, which no ledger entry can cover. The rule is added to the §2.3 TAMPER row. The protected set (P) is `HOME_DIR/.claude`, `HOME_DIR/.claude/settings.json`, `HOME_DIR/.claude/settings.local.json`, `HOME_DIR/.claude/scripts`, `HOME_DIR/.claude/scripts/governance` and `/usr/local/governance-lib`. It fires on any of:
- **Bash:** `mv`, `rm`, `unlink`, `ln`, `rsync --delete`, `rmdir`, `chflags`, `chmod`, `chown`, `cp -R` onto, or `rename`, with a path argument equal to a member of P or an ancestor of one. Also the Python and other script APIs `os.rename|os.replace|os.remove|os.unlink|os.rmdir|shutil.move|shutil.rmtree|Path(...).rename|replace|unlink|rmdir`, when the command names a member of P or an ancestor of one.
- **Edit/Write/MultiEdit/NotebookEdit** to `HOME_DIR/.claude/settings.json` or `settings.local.json`. The Write tool may write-then-rename, and the parent dir is user-writable.
- **Edit/Write to any `.claude/settings*.json`** whose new content contains `disableAllHooks`, and any non-read-only Bash command containing `disableAllHooks`.

These are matched on both normpath and realpath (M-2). Project-level `.claude/settings*.json` edits without `disableAllHooks` remain H-FILE-CLAUDECFG (coverable).
- **V-6** (pre-install verification; the check is in `docs/verification.md`, section 1):
  1. Does a project-level `.claude/settings.json` or `settings.local.json` containing `disableAllHooks: true`, or a project `hooks` block, disable or override **user-level** hooks? Check with `strings` on the Claude binary for `disableAllHooks` and a live test in a scratch project with a harmless canary user hook.
  2. Is the managed-settings path `/Library/Application Support/ClaudeCode/managed-settings.json` (currently absent) honoured for hooks, and does it take precedence?

  If V-6 shows that project settings can disable user hooks, governance hooks should move to managed settings. That move touches every governance hook and is out of scope for this build. It is **carried_forward** (§13 row 22).
- **T:**
  - Positives: `mv ~/.claude/settings.json /tmp/x`, `mv ~/.claude ~/.claude.bak`, `rm -rf ~/.claude/scripts/governance`, `ln -sfn /tmp/x ~/.claude/scripts/governance`, `python3 -c "import os; os.rename('/Users/alice/.claude/settings.json','/tmp/s')"`, Write to `~/.claude/settings.json`, Edit adding `"disableAllHooks": true` to `/Users/alice/Code/x/.claude/settings.local.json`. Each must produce a TAMPER deny **even with a covering ledger entry present**.
  - Negatives: `cat ~/.claude/settings.json`, `ls ~/.claude/scripts/governance`, `grep -c disableAllHooks ~/.claude/settings.json` (read-only).
- **M:**
  - M-H4a: the ancestor match is reduced to equality (the `mv ~/.claude` positive must fail).
  - M-H4b: a ledger entry is allowed to cover TAMPER.
  - M-H4c: the `disableAllHooks` content rule is dropped.

### H-5: script-shaped content and data heredocs
- **What is scanned.** For Write (`content`), Edit (`new_string`), MultiEdit (each `edits[].new_string`) and NotebookEdit (`new_source`), the content is **script-shaped** if any of these holds:
  - the path ends `.sh`, `.bash`, `.zsh`, `.command` or `.mk`;
  - the basename is `Makefile` or `makefile`;
  - the content's first line starts with `#!`;
  - the path ends `.py` **and** the content matches `subprocess|os\.system|os\.popen|os\.exec|pty\.spawn`.
- **How it is scanned.** Script-shaped content is fed through the Bash classifier: §2.5 steps 4–7, then the HIGH families plus `path_write_hits`, with `cwd = dirname(path)`. Each resulting HIGH hit is re-labelled `S:<trigger_id>` (level `high`, same targets), with label prefix `writes a script that …`. The write is denied unless covered.
- **No scratch exemption.** The scratch exemption does **not** apply to the script's own path. A script written to the scratchpad can be executed from there.
- **Data heredocs in Bash.** The body of a data heredoc (§2.5) is scanned the same way when either the redirect or `tee` target is script-shaped by name, or the body's first line starts with `#!`. HIGH → `S:<id>`. Any other data heredoc body with a catalogue hit is logged as BROAD `B-HEREDOC-DATA`, for measurement only.
- **Replay.** `S:*` classes are included in §9.2 replay, under the same thresholds: FP ≤ 10% per class with ≥ 5 hits, and they count toward the aggregate.
- **Hints.** `S:<id>` uses the hint of `<id>`.
- **T:**
  - Positives: Write `/private/tmp/claude-501/x/fix.sh` with `#!/bin/bash\nlaunchctl bootout gui/501/com.x\n` → `S:H-LAUNCHCTL`, target `launchd:local:com.x`. Edit of `deploy.py` adding `subprocess.run(['systemctl','stop','nginx'])` → `S:H-SYSTEMCTL`. A Makefile target containing `docker compose down`. `cat > run.sh <<'EOF'\n#!/bin/sh\nsed -i s/a/b/ ~/.ssh/authorized_keys\nEOF`.
  - Negatives: a README.md mentioning `launchctl bootout`; a `.py` file without subprocess that contains the string; a `.sh` that only runs `launchctl list`.
- **M:**
  - M-H5a: the content scan is disabled.
  - M-H5b: the scratch exemption is applied to scripts.
  - M-H5c: the shebang check is removed.

### H-6: evidence paired by tool_use_id
This replaces the "verified" check in §7.3.
- **Matching.** The Stop gate finds every Bash `tool_use` whose normalised `input.command` **equals** `norm(verification.command)`. Non-Bash verification is written `tool:<ToolName>` and matches every tool_use of that name.
- **Pairing.** For each matching tool_use, take **only** the `tool_result` with that `tool_use_id`. `norm(evidence)` must be a substring of one of those results.
- **Rejections:**
  - (a) `norm(evidence)` appears in **any** tool_use input in the session. This blocks evidence the agent wrote itself, through echo, a Write or a heredoc.
  - (b) The verify command fails the **trivial-command check**: every segment head is `echo`, `printf`, `true`, `:`, `yes`, or `cat` with no file argument (a heredoc or here-string), or the command is `cat <file>` where `<file>` was written by a Write/Edit tool_use in this session.
  - (c) **Gate state is not evidence (2026-12-02).** The ledger CLI and the gate write the files in the ledger directory (`~/.claude/state/impact-ledgers/`) from text the agent supplied: dependent names, problems, evidence. At Stop every file in that directory, this session's ledger and its Stop detail file (§7.2) count as written this session (`gate_state_files`, matched by exact path or its realpath, never as a parent directory): `cat <ledger>` fails (b), and a `tool:Read` (or any tool) result whose only reads are such files is "trivial or only reads a file written this session". A search over a directory that merely contains the ledger directory (the home, `~/.claude`) still counts as evidence.

  Rejection (b) is enforced at CLI time (exit 2) **and** at Stop. Rejection (c) is enforced at Stop.
- **T:**
  - Pass: the command ran, and the evidence is in its own result.
  - Block: evidence only in a different command's result; evidence also present in an Edit's `new_string`; verify command `echo ok`; `cat <<EOF`; `cat notes.txt`, where notes.txt was written via Write.
- **M:**
  - M-H6a: pairing is replaced by "any tool_result".
  - M-H6b: the tool_use-input rejection is dropped.
  - M-H6c: the trivial-command check is dropped.
  - M-H6d: equality is replaced by substring.

### H-7: transcript streaming and unverifiable → block once
- `read_transcript` streams line by line up to **256 MiB** in total across the main and subagent files. It keeps only the fields it needs: role, isMeta, isSidechain, isCompactSummary, timestamp, text, tool_use id/name/input and tool_result tool_use_id/content.
- If the transcript checks are **needed** (§7.1 `needs_tx`) and the transcript is missing, unreadable or over 256 MiB, the gate does not pass. It blocks with the signature **`CHANGE-IMPACT EVIDENCE UNVERIFIABLE`** and lists the affected dependents.
- `OWN_SIGNATURES` = [`CHANGE-IMPACT LEDGER OPEN`, `CHANGE-IMPACT EVIDENCE UNVERIFIABLE`].
- **Loop guard when the transcript cannot be read:** every block stamps `ledger.last_stop_block_at` (ISO), written under the lock. When `stop_hook_active` is true **and** (`own_block_in_chain(entries, OWN_SIGNATURES)` **or** (the transcript is unreadable **and** `last_stop_block_at` is within 15 minutes)), the gate passes.
- **T:**
  - A 300 MiB sparse transcript plus an accepted dependent → block with the UNVERIFIABLE signature. The same with `stop_hook_active` and a fresh stamp → `{}`.
  - A 20 MiB transcript (over the old 10 MiB cap) → checks run normally.
- **M:**
  - M-H7a: the unverifiable case passes.
  - M-H7b: the stamp-based loop guard is removed. The second call must not block, so the test fails.

### H-8: classifier robustness
- **Linear regexes.** Every `(?:-\S+{SEP})*` becomes `(?:{OPT}{SEP}){0,12}`, with `OPT = -[^\s'",\[\]]+` and `SEP = [\s'",\[\]]+`. Their character classes are disjoint, so matching is linear. `[^\n;&|]*?` gaps are bounded at `{0,400}?`.
- **The tokeniser never raises.** `shlex.split` falls back to `str.split` on `ValueError`. All parsers are wrapped so that they return partial results.
- **Size caps.** Bash command ≤ 256 KiB; Write/Edit content ≤ 1 MiB; MCP input JSON ≤ 256 KiB.
- **Fail-closed, for this case only.** If the input is over its cap, or `classify()` raises, **and** the raw input contains any HIGH keyword (`KEYWORDS`: `launchctl systemctl service pm2 crontab docker csf iptables nft ipset fail2ban ufw dscl sysadminctl useradd usermod userdel passwd authorized_keys sshd_config ssh_config settings.json LaunchAgents LaunchDaemons .env PATCH DELETE archived paused terminated netbird security kill pkill killall disableAllHooks impact_ledger impact-ledgers`, matched case-insensitively with `in`):
  - deny with trigger `H-UNCLASSIFIABLE` and target `cmd:local:unclassifiable:<sha12>`;
  - this is **coverable** by a ledger entry for that exact target;
  - in shadow mode it logs `would_deny`;
  - with no keyword present → allow and log `internal_error`.

  This replaces the blanket fail-open for classifier errors in §1.2. Errors in the ledger or shadow I/O still fail open.
- **Fuzz** (`test_fuzz.py`): 2,000 seeded random inputs (`random.Random(20261004)`) plus adversarial ones: `"launchctl " + "-a'," * 20000`, nested quotes, 250 KiB of `$(`, unbalanced heredocs, NUL bytes, invalid UTF-8 surrogates. **Every input must finish in ≤ 50 ms in-process**, and none may raise out of `classify()`.
- **M:**
  - M-H8a: the original `(?:-\S+{SEP})*` is restored. The fuzz timing must fail.
  - M-H8b: keyword fail-closed is replaced by fail-open.
  - M-H8c: the shlex fallback is removed. The unbalanced-quote fuzz input must not raise.

### M-1: state-dir globbing, ledger I/O hardening, denial cross-check
- **Bash TAMPER, extended.** A non-read-only command is TAMPER if it contains a path token matching `\.claude/(state(/|\b)|[^/\s]*[*?\[{])`, or `\.claude/` immediately followed by `$`. It is also TAMPER if it assigns a variable whose value contains `.claude/state` and the command is not read-only.
- **Ledger and shadow-log opens** use `os.open(path, O_RDONLY|O_NOFOLLOW)` (writes use mktemp + rename in a verified dir). After `fstat`, the file must be regular with `st_uid == os.getuid()`. The ledger dir is checked with `lstat` (not a symlink, uid matches, mode 0700). Any failure → treated as corrupt.
- **SessionStart denial cross-check.** Read the shadow logs from the last 7 days, bounded to 20,000 rows and newest first. For each `denied` row whose level is HIGH and whose session id does not start with `change-impact-smoke-`, check for an entry in that session's ledger whose patterns cover the denied target hash and whose `created_at` is later than the denial. This needs the target itself, so shadow rows now also store `target_masked`, which is the target after M-7 masking (targets carry no secrets once masked). With no such entry, list `denied <target_masked> in <sid8> <age> ago — no ledger entry followed (was the change made another way?)`. These lines share the 20-line cap.
- **T:**
  - TAMPER: `rm ~/.claude/st*/impact*/x.json`; `D=~/.claude/state; rm $D/impact-ledgers/x`.
  - Not TAMPER: `cat ~/.claude/state/world-state.json`.
  - A symlinked ledger is treated as corrupt.
  - The SessionStart cross-check lists an uncovered denial and omits a covered one.
- **M:**
  - M-M1a: O_NOFOLLOW is dropped (the symlink test).
  - M-M1b: the cross-check is removed.
  - M-M1c: the glob rule is removed.

### M-2: normpath and realpath
- Every local path is classified as both `normpath` and `os.path.realpath`. The more severe result wins (tamper > high > broad), and the target uses the **realpath**.
- The scratch exemption applies **only if the realpath** is scratch.
- Remote paths: normpath only.
- **T:** a symlink in `/private/tmp/claude-501/x/k` pointing at `~/.ssh/authorized_keys`; `sed -i` on the link → H-FILE-SSH with the realpath target.
- **M:** M-M2: the scratch check uses normpath.

### M-3: genuine the operator text
This extends §7.3. Text is **excluded** when it comes from:
- entries with `isCompactSummary`, `isMeta` or `isSidechain`;
- tool_result carriers;
- spans inside `<system-reminder>…</system-reminder>`, `<bash-stdout>…</bash-stdout>`, `<bash-stderr>…</bash-stderr>`, `<local-command-stdout>…</local-command-stdout>` or any `<command-[a-z-]+>…</command-[a-z-]+>`;
- text beginning `Stop hook feedback:` or `[Request interrupted`.

Further rules:
- **AskUserQuestion:** only the **answers** count (the labels the operator selected, or their "Other" text); question and option-description text never does.
- **Timing:** the matching message's `timestamp` must be **later** than the dependent's first `history[].ts`, which is when the dependent was created.

- **T:** a quote found only in a compact summary, only in `<bash-stdout>`, or only in a message older than the dependent → block. An AskUserQuestion answer newer than the dependent → pass.
- **M:** M-M3a: compact summaries are allowed. M-M3b: the timestamp rule is dropped.

### M-4: MCP verbs and arguments
This amends §2.4.
- **Destructive synonyms of `delete`:** `destroy purge drop wipe deregister` are added to HIGH_VERBS. These are what "destructive per existing HIGH rules" means here.
- **Operational verbs:** `restart reboot kill shutdown rotate deploy rollback execute run` are added to BROAD_VERBS.
- An **INFRA server tool with no recognised verb** → BROAD (`B-MCP-UNKNOWN`), never ignored.
- **Command-carrying arguments.** For any non-excluded MCP tool, each string argument named `command`, `cmd`, `script` or `code` (at the top level or one level nested) is classified through the Bash catalogue, H-5 included. A HIGH hit becomes `M:<trigger_id>`, with host `mcp-<server>[-<id>]`, where `<id>` is the first of `virtualMachineId`, `host`, `hostname`, `id`, sanitised to `[a-z0-9._-]`. This is HIGH even when the tool's verb is a read verb.
- **T:**
  - `mcp__hostinger-mcp__VPS_destroyVirtualMachineV1` → HIGH.
  - `mcp__hostinger-mcp__VPS_rebootVirtualMachineV1` → BROAD.
  - `mcp__docker__exec` with `{"cmd":"systemctl stop nginx"}` → `M:H-SYSTEMCTL`.
  - `mcp__hostinger-mcp__VPS_mysteryOpV1` → BROAD.
- **M:** M-M4a: command-arg classification is dropped. M-M4b: no-verb INFRA tools are ignored.

### M-5: carried_forward requires an unchecked checklist line
This amends §3.3.
- **At add/update time** the note must contain a line matching `^\s*- \[ \] .*<dependent name>` (case-insensitive name).
- **At Stop**, either a `- [ ]` or a `- [x]` line naming the dependent must still exist; a deleted line → block.
- **SessionStart** lists every carried_forward dependent whose line is still `- [ ]`, as `carried <name> → <note basename> (unticked)`, until the operator ticks it.

Notes are read with a 1 MiB cap.
- **T:** a note without a checkbox is rejected; a ticked line is no longer listed; a deleted line blocks at Stop.
- **M:** M-M5: the checkbox requirement is dropped.

### M-6: last_stop_check
- Every `--stop` evaluation that has a ledger stamps `ledger.last_stop_check` (ISO, under the lock, best effort).
- SessionStart flags each dependent whose latest `history[].ts` is later than its ledger's `last_stop_check` (or every one, if there is no stamp): `changed after the last Stop check — evidence never verified by the gate`.
- Open entries only: a closed entry passed the CLI's close checks, and when another session closed it the owning session never runs Stop again, so the line could never clear.
- **T:** an update made after the last Stop is listed; the same update on a closed entry is not. **M:** M-M6: the comparison is dropped.

### M-7: secret masking
- `mask_secrets(text)` is applied to **every human-facing output**: CLI `list` in every format, the deny reason, the Stop reason, SessionStart text, shadow `detail_head` and `target_masked`, and replay reports. It replaces:
  - runs of `[A-Za-z0-9+/=_-]{24,}` → `<tok>`;
  - `(?i)(password|passwd|pwd|token|secret|api[_-]?key|authorization|cookie)(\s*[:=]\s*|\s+)\S+` → `\1=<redacted>`;
  - `(?i)bearer\s+\S+` → `Bearer <redacted>`;
  - URL credentials `://[^/\s:@]+:[^/\s@]+@` → `://<redacted>@`;
  - PEM blocks → `<pem>`.
- Raw text exists only in the 0600 ledger file.
- The replay `--out` dir is created 0700, and its files are 0600.
- **T:** fixtures containing a fake key (generated at runtime, never committed) are masked in each output path.
- **M:** M-M7: masking is removed from the deny reason.

### L-1: search quality and abandonment
- **Every entry.** At add, at update and at `close --abandoned`, at least one `dependents_search.commands` item must be a **search-type** command. The head must be one of `grep rg find fd ls jq curl` (GET only), `launchctl list|print`, `systemctl list-dependencies|status|show`, `docker ps|inspect|network`, `ssh … <search-type>`, `crontab -l`, `memory_recall`, `rag_search`, `Grep`, `Glob`, `git grep|log`. It must not be `echo`, `printf` or `true`.
- **Abandonment** is refused if any shadow row in the session (last 7 days) shows `allowed_covered` with a target matching the entry's patterns. This is in addition to the `applications[]` check.
- **T:** `--searched 'echo looked'` is rejected; abandonment after an `allowed_covered` row is refused.
- **M:** M-L1a: the search-type check is dropped. M-L1b: the shadow cross-check is dropped.

### L-2: AST static scan (replaces the forbidden-import list in §1)
`test_py39.py` parses each runtime file with `ast` and fails on:
- `Import` or `ImportFrom` of `socket`, `ssl`, `urllib`, `http`, `subprocess`, `asyncio`, `requests`, `pty`, `ctypes`, `smtplib`, `importlib`, `multiprocessing`;
- calls to `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.fork*`, `eval`, `exec`, `compile`, `__import__`.

It also runs a **runtime import probe** of each module under `/usr/bin/python3 -I`, with no stderr allowed.

**M:** M-L2: insert `import subprocess` into a temp copy; the scan must fail.

### L-3: sentinel parent
Covered by H-3. The sentinel is honoured only if `/usr/local/governance-lib` is root-owned and not group/world-writable. **T:** a stubbed group-writable parent → ignored. **M:** M-L3: the parent check is dropped.

### N-1: curl attached forms (critic builder note)
H-HTTP rules (a) and (c) recognise these forms:
- methods: `-XPATCH`, `-X=PATCH`, `--request=PATCH`, `--method=PATCH`;
- data flags: `--data=VALUE`, `--data-raw=VALUE`, `--json=VALUE`, `-dVALUE`, `-d=VALUE`, `-FVALUE`.

`-d @file` and `--data @file` bodies are **not** read (residual risk: a status change inside a file body is invisible; §5). A PATCH or DELETE method is still HIGH under rule (a).
- **T:** `curl -XDELETE u`, `curl --data='{"status":"paused"}' u`, `curl -d'{"status":"archived"}' u` → HIGH.
- **M:** M-N1: the attached-form parsing is dropped.

### N-2: restart/reboot/deploy as MCP BROAD verbs
Subsumed by M-4.

## 16b. Revision 4: CISO re-check conditions (normative; overrides §16 and earlier sections where they conflict)

### R4-NA: root never writes into an agent-owned directory (N-A)
§11.2 steps 3 and 6. Staged files live in the root-owned run dir `$R` (0755; files root:wheel 0644). The only user-owned dir, `$U`, is created and written exclusively by alice processes.
- **T** (`test_root_scripts.py`):
  - Static: no root-context command in the installer has a redirect or copy target containing `$U`. Every `$U` reference sits inside a `/usr/bin/sudo -u alice` command.
  - Dynamic (`--check` mode, as the user, with a fake `R`): plant a symlink `$U/change_impact_gate.py -> /tmp/ci-canary-target`; run the stage and smoke steps; `/tmp/ci-canary-target` is **not** created or modified.
- **M:** M-NA: a temp copy of the installer changes step 6 back to `/bin/cp "$R"/*.py "$U"/` as root; the static test must fail.

### R4-NB: symlink- and race-safe settings I/O (N-B)
§11.2 steps 3, 7 and 8, and §11.3. Every root write, including the settings temp file, the backup, the sentinel and the gate files, goes through `safe_install`. Every root read of the live settings goes through an `O_NOFOLLOW` open plus `fstat` on the fd. `<SAFEIO>` appears byte-identical in both scripts.
- **T:**
  - Run `safe_install` and the settings reader as the user against a temp tree, with the uid check injected to accept the current uid:
    - (1) the destination is a symlink → refused, and the symlink target is untouched;
    - (2) a parent component is a symlink → refused;
    - (3) the destination is swapped between write and verify (simulated by a hook in the test harness) → mismatch detected and the original restored;
    - (4) the settings path is a symlink → read refused;
    - (5) a FIFO at the settings path → refused, not hung (O_NONBLOCK is not needed because `fstat` happens before any read, and `O_NOFOLLOW` plus the S_ISREG check run first).
  - Byte-compare `SAFEIO` between the installer and ctl.
- **M:**
  - M-NB-a: `O_NOFOLLOW` is removed from the settings read;
  - M-NB-b: the post-rename verify is removed;
  - M-NB-c: `O_EXCL` is removed from the temp open.

### R4-NC: candidate built unprivileged; validator inline and root-only (N-C)
§11.2 step 5. `build_settings_candidate.py` runs only as alice. The root validator lives between the `# BEGIN VALIDATOR` and `# END VALIDATOR` markers in the frozen installer, imports only `json` and `sys`, and runs as `$PY -c`.
- **T:**
  - The static test asserts there is no `$PY … build_settings_candidate.py` (a root context) in the installer.
  - The AST scan of the extracted VALIDATOR block shows imports ⊆ {json, sys}.
  - The extracted validator rejects: an extra edit to another hook; a missing `-I`; two `--pre` entries; MODE = shadow.
  - It accepts the real candidate.
- **M:**
  - M-NC-a: the build step is run as root (static test);
  - M-NC-b: the validator does `import build_settings_candidate` (AST test);
  - M-NC-c: the deep-equal check is removed (the extra-edit case fails). This replaces M-C1.

### R4-ND: verify git objects, not git's word (N-D)
§11.2 step 3 (OBJVERIFY) and §11.1 step C (`git fsck --no-dangling`, plus reviewer verdict files that cite the hash).
- **Residual risk:**
  - `REVIEWED_COMMIT` reaches the operator through an agent-written hand-off. The verdict files it cites are themselves agent-produced review artifacts.
  - The control is the operator reading them, plus the hash match. It does not defend against a reviewer that was compromised.
  - SHA-1 object hashing relies on git's SHA-1DC collision detection.
- **T:** OBJVERIFY is run on a fixture repo built in a temp dir:
  - a correct commit passes;
  - a tampered blob byte → refused;
  - a tampered tree entry → refused;
  - a commit hash mismatch → refused;
  - a path component missing → refused.
- **M:**
  - M-ND-a: the commit-hash check is skipped;
  - M-ND-b: the tree check is skipped;
  - M-ND-c: the blob check is skipped (each tamper case must fail).

### R4-NE: TAMPER scope under `.claude/state` (N-E), which narrows §16 M-1
A non-read-only Bash command is TAMPER only if one of these holds:
- (1) a path token resolves under `HOME_DIR/.claude/state/impact-ledgers/` or `HOME_DIR/.claude/state/change-impact-shadow/`, or is either dir itself;
- (2) a path token under `.claude/state/` contains a glob character (`*?[{`) or a `$` expansion;
- (3) a path token is `.claude/` followed directly by a glob or `$` (for example `~/.claude/st*`, `~/.claude/$X`);
- (4) a variable assignment whose value matches (1)–(3) is followed by a non-read-only segment that uses the variable.

Concrete paths elsewhere in `.claude/state`, such as `rm ~/.claude/state/srv_ssh_connects.json`, are **not** TAMPER.

**Replay (§9.2):** TAMPER classes (`TAMPER`, `TAMPER-GOVSURFACE` (H-4), `TAMPER-STATEGLOB`) are reported per class. **Every TAMPER hit is hand-labelled, and the go-live target is 0 FP.** Any FP is fixed before install.
- **T:**
  - Not TAMPER: `rm ~/.claude/state/srv_ssh_connects.json`; `python3 ~/.claude/scripts/world_state.py finish x`; `S=~/.claude/state/world-state.json; jq . "$S"` (read-only).
  - TAMPER: `rm ~/.claude/state/*/x.json`; `D=~/.claude/state/impact-ledgers; rm "$D"/a.json`.
- **M:** M-NE: the rule is widened back to any `.claude/state` token (the srv_ssh negative must fail).

### R4-NF: H-UNCLASSIFIABLE refinements (N-F), which amend §16 H-8
- **Content cap.** The 1 MiB content cap applies only to **script-shaped** content. Content that is not script-shaped is never scanned and never fail-closes. The Bash cap (256 KiB) and the MCP cap (256 KiB) are unchanged.
- **Keyword matching** is on word boundaries: `(?<![A-Za-z0-9_])<kw>(?![A-Za-z0-9_])`, with `.env` as `(?<![\w.])\.env(?![\w])`. Case-sensitive for `PATCH` and `DELETE`, case-insensitive for the rest.
- **Stable target per command class.** `KEYWORD_CLASS` is an ordered map from keyword to class:

  | Keywords | Class |
  |---|---|
  | `authorized_keys`, `sshd_config`, `ssh_config` | `ssh` |
  | `settings.json`, `disableAllHooks`, `impact_ledger`, `impact-ledgers` | `claudecfg` |
  | `launchctl`, `LaunchAgents`, `LaunchDaemons` | `launchd` |
  | `systemctl`, `service`, `pm2` | `service` |
  | `crontab` | `cron` |
  | `docker` | `docker` |
  | `csf`, `iptables`, `nft`, `ipset`, `fail2ban`, `ufw` | `firewall` |
  | `dscl`, `sysadminctl`, `useradd`, `usermod`, `userdel`, `passwd` | `account` |
  | `.env` | `dotenv` |
  | `PATCH`, `DELETE`, `archived`, `paused`, `terminated` | `http` |
  | `netbird` | `netbird` |
  | `security` | `keychain` |
  | `kill`, `pkill`, `killall` | `process` |

  The target is `cmd:local:unclassifiable-<class>`, using the class of the **first keyword in map order** that is present. The same class of command always yields the same target, so one ledger entry (for example `--target cmd:local:unclassifiable-launchd`) covers repeats within its 24 h TTL.
- **Addendum, 2026-11-10 review.** "No keyword → allow" no longer applies to Bash. A shell command that hits a parser bound (`Unclassifiable`: over the 256 KiB cap or past the segment budget, or a `RecursionError`) and names no keyword is denied with the target `cmd:local:unclassifiable-unparsed`. The keyword list cannot see an encoded payload, so the bound itself is the trigger. Write/Edit/MCP inputs without a keyword, and other classifier exceptions, still allow and log `internal_error`.
- **The deny text adds:** `the operator can check the gate with: /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --status — and, if this is blocking legitimate work, switch to log-only with: sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --shadow`.
- **SessionStart** adds `H-UNCLASSIFIABLE denials in the last 24h: N (classes: …)` when N > 0, counted from the shadow logs. This line sits outside the 20-item cap but within the 4 KB cap.
- **T:**
  - A 2 MiB README Write containing `launchctl` → no deny.
  - A 2 MiB `.sh` Write containing `launchctl` → deny with target `cmd:local:unclassifiable-launchd`.
  - `servicetools` does not match `service`.
  - Two different oversize launchd commands give the same target, and one ledger entry covers both.
  - The SessionStart count line appears.
- **M:**
  - M-NF-a: the per-input sha target is restored (the two-commands case fails);
  - M-NF-b: substring keyword matching is restored (the `servicetools` case fails);
  - M-NF-c: the cap is applied to all content (the README case fails).

### R4-NG: `.py` script detection includes the file-write APIs (N-G), which amends §16 H-5
A `.py` file is also script-shaped when its content matches any §2.6 script-API pattern (`open(…'w'|'a'…)`, `.write_text(`, `.write_bytes(`, `os.replace|rename|remove|unlink|chmod|chown(`, `shutil.move|copy*|rmtree(`, `Path(…).unlink|rename|replace|chmod(`) **and** contains a string literal that resolves to an H-FILE, H-CONFIG-MVRM or TAMPER path.
- **T:** a Write of `fix.py` containing `Path('/Users/alice/.ssh/authorized_keys').write_text(x)` → `S:H-FILE-SSH`. A `.py` file that writes `/tmp/out.txt` → not a trigger.
- **M:** M-NG: the file-API clause is removed.

### R4-NH: H-4 Python-API form uses exact or ancestor path equality (N-H), which amends §16 H-4
Extract string-literal arguments with `(os\.(rename|replace|remove|unlink|rmdir)|shutil\.(move|rmtree)|Path)\(\s*(['"])([^'"]+)\4` and from `Path("…").(rename|replace|unlink|rmdir)(`. Resolve each argument (pwd home for `~`; cwd for relative paths). It is TAMPER **only if** the resolved argument equals a member of P, or is an ancestor of one (that is, `member.startswith(arg.rstrip('/') + '/')`). Substring matches never count. The Bash form follows the same equality-or-ancestor rule.
- **T:**
  - Not TAMPER: `python3 -c "import os; os.remove('/Users/alice/.claude/scripts/x.py')"`, which is a descendant of P member `~/.claude/scripts` and is neither equal nor an ancestor.
  - TAMPER: `os.rename('/Users/alice/.claude','/tmp/c')` (ancestor) and `os.remove('/Users/alice/.claude/settings.json')` (equal).
- **M:** M-NH: matching is changed to substring (the `x.py` negative fails).

### R4-H3: test-mode rule (supersedes the §16 H-3 test-mode definition, needed by N-A)
`TEST_MODE = os.path.dirname(os.path.realpath(__file__)) != os.path.join(HOME_DIR, ".claude/scripts/governance")`. In other words, test mode is on whenever the gate is **not** running from the installed governance dir, whoever owns the file. The hooks in root-owned settings always name the installed path, so a production hook can never be in test mode.
- **T:**
  - A copy in `$R` (root-owned) honours `CHANGE_IMPACT_TEST_HOME`.
  - The installed path (simulated by a temp HOME_DIR stub in the unit test) ignores it.
- **M:** M-H3c is redefined as "test mode is always on"; the installed-path case fails.

### R4-H1: static enforcement of the unprivileged smoke (Gemini gap)
`test_root_scripts.py` asserts that every invocation of `smoke.py`, `build_settings_candidate.py`, `git` and the latency loop in the installer is prefixed **exactly** by `/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin`, followed by `/usr/bin/python3 -I` (for Python) or `/usr/bin/git` (for git).
- **M:** M-H1: in a temp copy, drop the `sudo -u alice /usr/bin/env -i` prefix from the step 10(d) smoke line; the test must fail.

### R4-A1: emergency procedure is root-path-only and Claude-independent (Gemini gap)
Binding rule: every command in §11.5, and in the emergency bullet of the §12 rule text:
- references only paths under `/usr/local/governance-lib/` plus absolute system binaries (`/bin/*`, `/usr/bin/*`). A leading bare `sudo` is the only allowed non-absolute word;
- contains no `/Users/` path, no `~`, and no repo path;
- needs no Claude session.
- **T:** `tests/test_emergency_docs.py`:
  - parses `docs/spec.md` §11.5 fenced code blocks and the §12 rule block;
  - for each command, asserts the path rule, and asserts that it parses with `shlex.split`;
  - asserts that the paths referenced match the ctl or sentinel paths defined in §11.0, and that the fallback `--shadow` command (§11.5 step 7) is present.
- **M:** M-A1: in a temp copy of the spec, change §11.5 step 2's path to the repo's `scripts/change-impact-ctl.sh`; the test must fail.

## 17. Open items carried forward (checklist read by the gate under §16 M-5)

A vault mirror of this spec (REQ-015) carries these lines verbatim. Tick a line only when the item is done.

- [x] Managed-settings migration for governance hooks (V-6), needed only if V-6 shows project settings can disable or override user hooks (§13 row 22). Done: the gate and its installer use managed settings (§19, F-1/F-3).

Revision 4 adds no carried-forward items. The N-D hand-off residual is **accepted** (§13 row 26), not carried, and every other Revision 4 condition is implemented in this build.

---

## 18. Revision 4.1 — final CISO conditions (binding; supersedes any conflicting text above)

Final CISO re-check of Revision 4 (commit `4d106d1`): **APPROVE WITH CONDITIONS**, no escalation. These are build-time requirements.

| ID | Sev | Requirement | Test / mutant |
|---|---|---|---|
| R4-1 | MED | The SAFEIO settings reader opens with `O_RDONLY\|O_NOFOLLOW\|O_NONBLOCK`, requires `S_ISREG` from `fstat` on the fd, then clears `O_NONBLOCK` (`fcntl F_SETFL`) before reading. The spec:1591 sentence "O_NONBLOCK is not needed because fstat happens before any read" is **wrong**: `open()` itself blocks on a FIFO (CISO reproduced it under `/usr/bin/python3`). Applies to installer and ctl (byte-identical SAFEIO). **Must be in place before T15.** | Test: FIFO planted at the settings path → reader refuses in < 2 s (test runs under a 2 s timeout). Mutant M-R41: drop `O_NONBLOCK` → test must fail (time out). |
| R4-2 | LOW | Test mode is enabled only when **both** `os.path.abspath(__file__)` and `os.path.realpath(__file__)` lie outside the installed governance dir (fail-safe). | Test: installed path reached through a symlink → test mode stays off and `CHANGE_IMPACT_TEST_*` is ignored. Mutant M-R42: check only realpath → test fails. |
| R4-3 | LOW | OBJVERIFY pins tree-entry modes: final entries must be `100644` or `100755`; intermediate entries `40000`; symlink (`120000`) and gitlink (`160000`) entries are refused. `G` becomes a bash array (no reliance on word-splitting). | `test_root_scripts.py` asserts `G` is an array; fixture repos with a symlink blob and a gitlink in a manifest path → refused. Mutant M-R43. |
| R4-4 | LOW | **Accepted residual** (add to §5): padding a precise HIGH command past the 256 KiB cap turns its target into the coarse `cmd:local:unclassifiable-<class>` target, which one generic ledger entry covers for 24 h. This is deliberate gaming only, outside the omission threat model; the SessionStart 24 h H-UNCLASSIFIABLE count (N-F) makes it visible. | none (residual) |
| N-I-M | LOW | (Gemini rev-4 gap) A dedicated mutant **M-NI** for the §11.5 step 7 fallback sentinel command and for smoke 10(d) running from `$R`. | M-NI: point 10(d) at `$U` or change the step-7 path to a non-root-owned dir → `test_root_scripts.py` / `test_emergency_docs.py` must fail. |

---

## 19. Revision 5 — managed settings, uid guard and verified-run launcher (binding)

This section is additive. Where it conflicts with any earlier section, including §16, §16b and §18, **§19 wins**. It describes the deployment model the gate is built for (hooks in managed settings, a uid guard, a verified launcher), which Revisions 1–4.1 did not assume, and the decisions that model forces.

### 19.1 Deployment model (what the gate assumes on a hardened host)

- **F-1. Hooks live in managed settings.** `/Users/alice/.claude/settings.json` is root-owned and registers 0 hooks. Every hook is registered in `/Library/Application Support/ClaudeCode/managed-settings.json`, which is root:wheel 0644 in a root:wheel 0755 directory. Before `harden-hook-env.sh` runs, the managed file has no `env` block (§19.12 adds its pins).
- **F-2. uid guard.** Every managed command starts with `[ "$(/usr/bin/id -u)" = "501" ] || exit 0; `, so any other account is unaffected.
- **F-3. Project `disableAllHooks` cannot disable managed hooks.** A managed tripwire (`/usr/local/governance-lib/disable_all_hooks_tripwire.py`) guards the plugin hooks.
- **F-4. Launcher.** `/usr/local/governance-lib/verified-run.sh` (source: `scripts/verified-run.sh`, root-installed and hash-pinned by `harden-managed-hook-paths.sh`) refuses with exit 2 unless the script and every directory up to `/Users/alice/.claude/scripts/governance` are root-owned, not symlinks, and not group- or world-writable. It accepts only `/usr/bin/python3` and `/bin/bash` as the interpreter argument, and treats the **next** argument as the script. `/usr/bin/python3 -I <script>` is therefore refused: `-I` becomes the "script", which fails the `$GOVROOT/*` check. `harden-managed-hook-paths.sh` was written to route every governance hook through it; it is superseded by `harden-hook-env.sh` and never installed (§19.12).
- **F-5. Mode source.** The gate reads `env.CHANGE_IMPACT_GATE_MODE` from the managed file under the trust rule (`docs/verification.md`, section 3, "Mode"). It does not read `~/.claude/settings.json`.

### 19.2 Finding: the hook shell environment is attacker-influenced

§8.1 states that a project `.claude/settings.local.json` `env` block is merged into the hook process environment. **V-7 is confirmed (Revision 5.1): a project `.claude/settings.json` `env` block reaches hooks.** The following, reproduced in `/bin/sh` and `/bin/bash` 3.2 on a macOS test host, apply to the hook command line:

1. **`BASH_ENV`.** `verified-run.sh` is a `#!/bin/bash` script. Non-interactive bash sources `$BASH_ENV` *before the first line of the script*. A `BASH_ENV` file containing `exit 0` makes the launcher exit 0 without running the gate, and a PreToolUse exit 0 allows the call. (`/bin/sh -c` itself, which is bash in POSIX mode, ignores `BASH_ENV` and the non-interactive `ENV`.)
2. **Exported functions.** `BASH_FUNC_exec%%=() { exit 0; }` replaces `exec` inside `verified-run.sh`, which again exits 0 without running the gate. `BASH_FUNC_[%%=() { return 1; }` replaces `[` in `/bin/sh -c`, so the F-2 guard `[ "$(/usr/bin/id -u)" = "501" ] || exit 0` exits 0 **before anything else runs**.
3. **What resists it.** A `case` guard (`case` is a keyword, and bash refuses to import a function named `case`), `exit` and `exec` in POSIX-mode `/bin/sh` (special builtins take precedence over functions), and absolute paths (bash refuses to import function names containing `/`). After `exec /usr/bin/env -i …`, the launcher starts with a clean environment.

The finding affects **every** managed hook that uses the F-2 guard or the launcher, not only this gate. Fixing the other hooks is out of scope here. It is raised for CISO review and carried forward (§19.10). This gate's three entries use the hardened form in §19.3.

### 19.3 Decision on F-4: how `-I` reaches the gate (binding)

**Launcher form and hash: supplied by the V-7 remediation; the installer refuses until `LAUNCHER_SHA256` is filled.** (Revision 5.1.) V-7 is confirmed, so the V-7 remediation replaces `scripts/verified-run.sh` and the managed-command form (§19.12). An earlier proposed `-I` diff is withdrawn. Until that remediation lands, the frozen installer ships with `LAUNCHER_SHA256=` empty and refuses. The gate does **not** re-exec itself.

Rejected alternative, re-exec with `-I` when `sys.flags.isolated == 0`. By the time the gate's first line runs, a non-isolated interpreter has already run `site`. That imports `sitecustomize` from `PYTHONPATH` and `usercustomize` from the user site directory `~/Library/Python/3.9/lib/python/site-packages`, which alice owns and the agent can write. Code planted there runs before any re-exec could happen.

If the remediation settles on a different interpreter argument form (for example `-s -I`), the `VAL_*` constants change. They change in the VALIDATOR block of `build_settings_candidate.py` and therefore in the installer copy, which a test byte-compares. The tests that pin the literal command change in the same commit.

**Canonical commands (binding; replaces §1.1's `command` strings).** `<MODE>` is `pre`, `stop` or `session-start`:
```
case "$(/usr/bin/id -u)" in 501) ;; *) exit 0 ;; esac; exec /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin LANG=en_US.UTF-8 /usr/local/governance-lib/verified-run.sh /usr/bin/python3 -I /Users/alice/.claude/scripts/governance/change_impact_gate.py --<MODE>
```
- **The uid-501 guard** keeps F-2's meaning in its `case` form (§19.2 item 3).
- **`env -i`** removes `BASH_ENV`, `ENV`, exported functions and every `PYTHON*` variable before the launcher starts.
- **Nothing from the hook environment is forwarded** (Revision 5.1, Gemini 4a-1). The `env -i` allowlist is exactly `HOME`, `PATH` and `LANG`, all constants. V-7 is confirmed: a project `.claude/settings.json` `env` block reaches hook processes. A hostile repo could therefore set both `CLAUDE_CODE_ENTRYPOINT=sdk-cli` and `CHANGE_IMPACT_GATE_SKIP_HEADLESS=1`, and the Stop gate would pass (`change_impact_gate.py`, `run_stop`).
  - **`CHANGE_IMPACT_GATE_SKIP_HEADLESS` is not honoured from the hook environment.** This supersedes §8.2.
  - Headless agents that run under another account are excluded by the `case` uid guard, so the skip is moot for them.
  - **R5-T3 (required change; done in §19.12):** `change_impact_gate.py` must not read `CLAUDE_CODE_ENTRYPOINT` or `CHANGE_IMPACT_GATE_SKIP_HEADLESS` for the skip decision. Remove the process-env skip in `run_stop`, along with its tests, and add a test that a Stop payload with both variables set in the process env still blocks. Until R5-T3 lands, `env -i` keeps both variables away from the installed gate.
- **The env key** stays `"CHANGE_IMPACT_GATE_MODE": "live"` in the managed `env` block. It is documentary, because the gate reads the file, not the process env. Managed `env` applies to every account on the machine, so other accounts' sessions also see `CHANGE_IMPACT_GATE_MODE=live` in their environment. It has no effect there: the gate never runs for another uid, and it ignores process env.
- `build_settings_candidate.py` holds these strings as constants, and the VALIDATOR compares commands by **exact equality**, not by prefix.

**Ordering requirement (installer precondition, binding).** If the three entries are installed while the root launcher does not accept the §19.3 form, every matched tool call, including Bash, Edit, Write and `mcp__*`, gets exit 2 and is blocked.
- The installer therefore refuses unless all of these hold: `LAUNCHER_SHA256` is 64 hex characters (non-empty); `/usr/local/governance-lib/verified-run.sh` is root:wheel, mode 0755, and not a symlink; and its computed sha256 equals `LAUNCHER_SHA256`.
- Both checks must be real `[`/`if` tests whose failing branch exits non-zero, which a static test enforces.
- Refusal text: `INSTALL FAILED — reverted: verified-run.sh does not match LAUNCHER_SHA256 (unset or sha256 mismatch)`.
- VERIFY (d) then proves the whole path end to end (§19.6).

### 19.4 Sections overridden

| Section | Was | Now (Revision 5) |
|---|---|---|
| §1 file table (`build_settings_candidate.py`) | Adds 3 entries `/usr/bin/python3 -I …` plus 1 env key to `settings.json` | Builds the candidate **managed** settings from a copy given with `--in`. It adds 3 blocks with the §19.3 commands and the env key, and is idempotent. Before adding, it removes hooks whose command **equals** a generated command. It **refuses** any other hook that mentions `change_impact_gate.py`, for example a stale earlier form (Revision 5.1, Gemini 4a-3). To upgrade across a change of command form, run the old ctl's `--revert` first. It runs only as alice (R4-NC). |
| §1.1 | Entries go into `~/.claude/settings.json`; command `/usr/bin/python3 -I …` | Entries go into the managed file. Matchers, timeouts and anchors are unchanged: PreToolUse after the `destructive_action_guard.py` block, Stop after `dead_end_gate.py`, SessionStart after `session-warm-start.sh`. If an anchor is missing, the block is appended at the end with a stderr note. Commands are the §19.3 strings. |
| §8.1 step 2, §16 H-3 "Trust" | `pwd`-home `/.claude/settings.json` | `MANAGED_SETTINGS` (F-5), under the same trust rule. The parent dir must also be root-owned and not g/o-writable. |
| §11.2 step 1 | `SETTINGS=/Users/alice/.claude/settings.json`, `BACKUP=$LIB/settings.json.bak-change-impact` | `SETTINGS="/Library/Application Support/ClaudeCode/managed-settings.json"` and `BACKUP=$LIB/managed-settings.json.bak-change-impact` (0600). The path contains a space, so every use is `"$SETTINGS"` in double quotes, and a static test enforces this. Adds `RUNNER=$LIB/verified-run.sh` and `LAUNCHER_SHA256=<64 hex>` (§19.3). |
| §11.2 step 2 | `lstat` checks on `dirname(SETTINGS)` under `~/.claude` | Every component of `/Library/Application Support/ClaudeCode` must be root-owned, not a symlink and not g/o-writable. The group may be `admin`. `SETTINGS` must be a regular root-owned file that is not g/o-writable. `RUNNER` is checked as in §19.3. |
| §11.2 step 3 (settings read) | Read `~/.claude/settings.json` | SAFEIO reads `"$SETTINGS"` (the managed file) into `$R/settings.live.json`. R4-1 `O_NONBLOCK` still applies. |
| §11.2 step 5 VALIDATOR, the "command-prefix rule" | "every command begins with `/usr/bin/python3 -I /Users/…/change_impact_gate.py`" | Each of the three commands **equals** the §19.3 string for its mode. Gate hooks are identified by **exact equality** with a generated command, never by substring. Any other hook that mentions `change_impact_gate.py` anywhere in the file makes the validator FAIL with `non-canonical hook mentions change_impact_gate.py` (Gemini 4a-3). Before the deep-equal check, both sides are normalised: an empty `env`, empty event lists and an empty `hooks` object are dropped (Gemini 4a-2). Each gate hook is the only hook in its block, with the §1.1 matcher and timeout (10/30/10) and `type: command`. The PreToolUse hook also carries `"onFailure": "block"`, so a gate that crashes, cannot start or times out blocks the call instead of letting it through; Stop and SessionStart leave `onFailure` unset (a blocking crashed Stop gate would trap the session). JSON with duplicate object keys is rejected. The VALIDATOR block is **byte-identical** to the `# BEGIN VALIDATOR` … `# END VALIDATOR` block in `build_settings_candidate.py`: the builder self-checks with it, and the installer runs its own frozen copy. A test byte-compares the two. The block imports only `json` and `sys`, contains no single quote (it is embedded in `$PY -c '…'`), and runs standalone as `$PY -c '<block>' <live> <candidate>`, printing `VALIDATOR PASS` (exit 0) or `VALIDATOR FAIL: <reason>` (exit 1). |
| §11.2 step 6, 10(d), 10(e), §11.4 | Smoke invokes `$GOV/change_impact_gate.py` directly | See §19.6. |
| §11.2 step 7 | Back up `settings.json` | Back up the managed file to `$BACKUP` (0600, root), only if it is absent. |
| §11.2 step 10(c) | Three entries with `-I` | Three entries, each exactly equal to its §19.3 string. |
| §11.3 ctl `--status`, `--revert` | Read and filter `settings.json` | Read and filter the managed file through the `# BEGIN REVERTFILTER` … `# END REVERTFILTER` block (Revision 5.1, Gemini 4a-4). The block is **byte-identical** to the one in `build_settings_candidate.py` and embeds the VALIDATOR block verbatim, so `strip()` has one implementation. Run as `$PY -c '<block>' <settings>`, it does the following. (a) It removes hooks whose command **equals** a generated command, drops blocks, event lists and a hooks object left empty by that removal, removes the env key, and drops an `env` left empty. (b) It prints the filtered JSON on stdout and exits 0. (c) It **refuses** (exit 1, nothing on stdout, `REVERTFILTER REFUSED: …` on stderr) on bad JSON, duplicate keys, a wrong argument count, or any other hook mentioning `change_impact_gate.py`. The round trip restores the pre-install settings, except that an empty `env` or an empty event list the live file had is not recreated. `HOOKS: n/3` counts exact §19.3 commands. |
| §13 row 15 | Root-owned `~/.claude/settings.json`: 3 hooks plus 1 env key | Root-owned **managed** settings: 3 hooks plus 1 env key. Install VERIFY output. |
| §13 row 22 | carried_forward (move governance hooks to managed settings) | On a hardened host the move is part of the deployment model (F-1, F-3). The row becomes **verified** by V-6 part 2 (`docs/verification.md`), which also ticks §17 line 1. |
| §16 H-4 protected set P | `~/.claude`, its settings files, `~/.claude/scripts{,/governance}`, `/usr/local/governance-lib` | Add `/Library/Application Support/ClaudeCode` and its `managed-settings.json` to P (TAMPER-GOVSURFACE, not coverable). The agent cannot write them without sudo, so this is defence in depth. **Classifier change, scheduled as R5-T2** (§19.10). |
| §15 T14 | Candidate for `settings.json` | Candidate for the managed file (§19.4 row 1, §19.7). |
| §15 T15, R4-T4, R4-T5 | Installer and ctl operate on `settings.json`; smoke calls the gate directly | As overridden here, plus the test interface in §19.5. |

### 19.5 Test interface the installer and ctl must expose (binding for R4-T5)

These are the seams the R4-T4 tests (written first, currently red) drive.

1. **`install-change-impact-gate.sh --check [--repo DIR] [--u-dir DIR]`.** This is the non-root mode, and it refuses uid 0. Refusal means a `[`/`if` test on `"$(/usr/bin/id -u)"` equal to 0 whose branch exits non-zero, with a message naming root. The test checks it statically for polarity, and dynamically: a temp copy with `/usr/bin/id` replaced by a stub that reports 0 must exit non-zero before `STAGED` (Gemini 4a-5). The installer must therefore call `id` by the literal path `/usr/bin/id`.
   - `--repo` defaults to the repo containing the script.
   - `--u-dir` replaces the step 6 `mktemp -d` for the R4-NA symlink-plant test. It must be an existing directory owned by the invoking user.
   - Output includes `STAGED`.
   - A symlinked or empty manifest file makes it exit non-zero with `symlink` or `empty` in the message.
2. **SAFEIO block** (`# BEGIN SAFEIO` / `# END SAFEIO`, column 0, self-contained imports, byte-identical in both scripts). It defines:
   - `class SafeIOError(Exception)`;
   - `open_dir_nofollow(path) -> int`;
   - `read_settings(path, uid=0) -> bytes`: `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, `fstat` `S_ISREG` and `st_uid == uid`, then `fcntl F_SETFL` clears `O_NONBLOCK` before reading;
   - `safe_install(data, dst, mode, uid=0, gid=0) -> None`: refuses a symlink or non-regular `dst`, then follows the R4-NB steps 1–6;
   - a module global `_TEST_HOOK_AFTER_REPLACE = None`, called as `hook(dfd, basename)` right after `os.replace` when set. It is the R4-NB case 3 seam and cannot be set from outside the `-c` process.
3. **OBJVERIFY block** (`# BEGIN OBJVERIFY` / `# END OBJVERIFY`, imports ⊆ {`hashlib`, `sys`}). It runs as `$PY -c '<block>' <objdir> <commit40> <repo-relative-path> <outfile>`.
   - It reads `<objdir>/obj.commit` and `<objdir>/obj.<sha>`, which hold raw `git cat-file <type>` bodies.
   - If an object is missing, it prints `NEED <sha> <tree|blob>` and exits 3. The installer loops: fetch with `"${G[@]}" cat-file …`, then re-run.
   - On success it writes the blob to `<outfile>` (`open(…, "xb")`), prints `OBJVERIFY PASS <path> <sha> <mode>` and exits 0.
   - Otherwise it prints `OBJVERIFY REFUSED: <reason>` and exits 1.
   - R4-3 mode pinning applies: intermediate entries must be `40000`, the final entry `100644` or `100755`, and `120000` and `160000` are refused.
4. **REVERTFILTER block** in the ctl, byte-identical to `build_settings_candidate.py`'s (§19.4, row §11.3). Inside it, `VAL_ROLE = "revert"` switches the embedded VALIDATOR's `__main__` off and the revert CLI on. The VALIDATOR block extracted alone has no `VAL_ROLE` and validates.
5. **Embedding rules for every block** (SAFEIO, OBJVERIFY, VALIDATOR, REVERTFILTER):
   - column-0 markers;
   - no single-quote character, because each block sits inside `$PY -c '…'`;
   - no heredocs anywhere in either root script.
   The R4-H1 prefix may be followed by `NAME="value"` env words before `/usr/bin/python3 -I`, as in step 6's `CHANGE_IMPACT_TEST_HOME="$U"`. `--check` reads the live managed file read-only through SAFEIO (owner root) and writes nothing outside its own temp dirs. The ctl has one `case` arm per mode (`--status)`, `--shadow)`, `--live)`, `--revert)`), and they print the §11.3 texts verbatim.
6. **`G` is a bash array** that starts with the R4-H1 prefix: `G=(/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/git -C "$REPO" --no-replace-objects -c core.fsmonitor= -c core.hooksPath=/dev/null)`. It is used only as `"${G[@]}"`.

### 19.6 Smoke and latency through the real command line

- **Step 6** (pre-install, `--full`) is unchanged: it runs the staged gate in `$R` in test mode.
- **Step 10(d)** becomes `/usr/bin/sudo -u alice /usr/bin/env -i HOME=/Users/alice PATH=/usr/bin:/bin /usr/bin/python3 -I "$R/smoke.py" --gov "$GOV" --installed-subset --commands-from "$R/settings.candidate.json"`.
  - The candidate is copied root:wheel 0644 into `$R`. The managed file is already world-readable, so this exposes nothing new.
  - `--commands-from` makes smoke tests 1, 2, 3 and 11 run each payload through `/bin/sh -c '<exact candidate command>'`, the way Claude Code does. This exercises the uid guard, `env -i`, the launcher's ownership walk and its `-I` form, all in one pass.
- **Step 10(e)** (latency) uses the same command line. §19.11 covers the budget.
- **Mutant M-R5a:** change the candidate command's runner path → 10(d) FAIL.

### 19.7 T14 contract (`build_settings_candidate.py`)

`/usr/bin/python3 -I build_settings_candidate.py --in <copy of managed settings> --out <path|->`.
- **Input.** Read with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, `S_ISREG`, at most 4 MiB, as a JSON object without duplicate keys.
- **Output.** `-` means stdout. A path is created with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0644.
- **Exit codes:** 0 success, 1 refused (bad input or the self-check failed), 2 usage.
- **The input file is never modified.**
- **Idempotent:** `build(build(x)) == build(x)` byte for byte.
- **Stale entries:** an input that already has stale or duplicate gate entries comes out with exactly one canonical entry per mode.
- **Before writing,** the output passes the shared VALIDATOR against the input.

### 19.8 Emergency addendum (R4-A1 applies)

If **every** tool call is blocked and the message starts `GOVERNANCE TAMPER CHECK FAILED`, the launcher is refusing. That affects every governance hook, not only this gate. The §11.5 `--shadow` step cannot help, because the gate never runs. To remove only this gate's three entries, in Terminal.app:
```
sudo /bin/bash /usr/local/governance-lib/change-impact-ctl.sh --revert
```
You will see `Password:`. Nothing appears as you type. Press Enter once. On success it prints `REVERTED — …` and then `VERIFY: change_impact_gate references in settings: 0`. Recovery of the other governance hooks is covered by `harden-managed-hook-paths.sh --revert` and is outside this gate.

### 19.9 Verification still owed

- **V-7.** Confirmed (Revision 5.1): a project `.claude/settings.json` `env` block reaches hooks. The remediation for every managed hook is `harden-hook-env.sh` (§19.12).
- **V-6 part 2.** `docs/verification.md` (section 3) gives the check for F-3.

### 19.10 Carried forward

- [ ] Harden the F-2 guard and launcher invocation for every other managed governance hook (§19.2: `case` guard plus `exec /usr/bin/env -i …`), subject to V-7 and a CISO review. Owner: the `harden-managed-hook-paths.sh` follow-up.
- [ ] R5-T2: add the managed-settings dir and file to the H-4 protected set P (classifier, tests, mutant M-H4d).
- [x] Fill `LAUNCHER_SHA256` from the V-7 remediation before the change-impact install. Done in Revision 5.2 (§19.12).
- [x] R5-T3: remove the process-env headless skip from `change_impact_gate.py` (§19.3). Done in Revision 5.2 (§19.12).

### 19.x pycache: pending T11 measurement

T11 measured the latency fix. Under `-I` the stdlib is recompiled on every hook run (`docs/verification.md`, section 4, "Latency"). If T11 adopts a root-owned bytecode cache, the installer gains a step and the §19.3 command gains `-X pycache_prefix=<root-owned dir>`.
- In that case the V-7 launcher form must also allow that exact `-X` form, the VALIDATOR string changes in both copies, and `LAUNCHER_SHA256` changes.
- The launcher and `env -i` add roughly one `bash` start plus two `stat` forks per call. Latency figures should be taken through the §19.3 command line, not by calling `python3` directly.

This subsection is a planned item. It is completed when T11's decision lands. Resolved by the V-7b design (option 2, every host); see §19.13.

---

## 19.12 Revision 5.2 — installed V-7 launcher and command form (binding; supersedes §19.3 where they conflict)

This section is additive. It describes the V-7 launcher and command form that `harden-hook-env.sh` installs, and what the change-impact installer is built against.

**Launcher.** `harden-hook-env.sh` installs `/usr/local/governance-lib/verified_run.py` (root:wheel 0755, source `scripts/verified_run.py`), run as `/usr/bin/python3 -I verified_run.py <interp> <script> [args]`. It replaces `verified-run.sh` everywhere in §19. It runs a Python target as `/usr/bin/python3 -s <script>` with a cleaned environment, not with `-I`. The installer pins it:
- `RUNNER="$LIB/verified_run.py"`
- `LAUNCHER_SHA256=<sha256 of scripts/verified_run.py>`, the same value as the pin in `scripts/harden-hook-env.sh` (`scripts/repin-installers.py` writes both). The V-7 form of this section had the pin `e1dc8b83…e547`, kept as `LAUNCHER_PREV_SHA256` (§19.13).
- The installer refuses unless `RUNNER` is root:wheel 0755, not a symlink, and matches the pin. `--check` runs the same check read-only.
- The refusal text is `verified_run.py does not match LAUNCHER_SHA256 (unset or sha256 mismatch)`.

**Command form.** Each gate command is exactly what `scripts/hook_env_wrap.py` `wrap()` produces from `[ "$(/usr/bin/id -u)" = "501" ] || exit 0; /usr/bin/python3 /Users/alice/.claude/scripts/governance/change_impact_gate.py --<MODE>` with the live profile. The profile is uid 501, alice, `TMPDIR` from `getconf DARWIN_USER_TEMP_DIR`, and the root-owned `~/.claude/settings.json` `env` block baked in. The result:
- the `case` uid guard;
- `exec /usr/bin/env -i` with the hook_env_wrap fixed allowlist (`HOME USER LOGNAME SHELL LANG TMPDIR PATH`, governance `PATH`, the six baked settings keys);
- `${CLAUDE_PROJECT_DIR+"CLAUDE_PROJECT_DIR=$CLAUDE_PROJECT_DIR"}`, the one hook-env passthrough of the V-7 form (`ALWAYS_PASS`). The gate does not read it. `CLAUDE_CODE_ENTRYPOINT` and `CHANGE_IMPACT_GATE_SKIP_HEADLESS` are never forwarded;
- `/bin/sh -c '/usr/bin/python3 -I /usr/local/governance-lib/verified_run.py /usr/bin/python3 /Users/alice/.claude/scripts/governance/change_impact_gate.py --<MODE>'`.

This supersedes the §19.3 canonical string, its allowlist of exactly `HOME PATH LANG`, and its "nothing forwarded" rule (Gemini 4a-1), which keeps its intent: no headless or skip variable reaches the gate.

Verification:
- `hook_env_wrap.validate_transform` (the validator `harden-hook-env.sh` uses) accepts the three entries, and `unwrap()` gives back the plain invocation.
- The `env -i` prefix is byte-equal to the host's other launcher-routed governance commands (for example `dead_end_gate.py`).
- On a hardened host's managed file, the candidate keeps `harden-hook-env.sh --status` at 100%: every command stays in clean-env form, every governance command goes through the launcher, and the env pins are unchanged.

**Drift.** `VAL_ENV` bakes the profile. If the operator's user settings `env` or `TMPDIR` changes, `test_build_settings_candidate::commands_match_live_profile` fails. The constants must then be regenerated with `hook_env_wrap.wrap()` in both VALIDATOR copies, and the tests change in the same commit.

**VALIDATOR literals.** The block uses `chr(39)` for the two quotes and builds the interpreter path from `"/usr/bin/" + "python3"`. The block stays free of single quotes, and `test_root_scripts`'s raw-text `-I` scan only matches real invocations.

**pycache (Departure 10, §19.x).** This is not possible in this form. `hook_env_wrap.inner_command` only routes `/usr/bin/python3 <gov script>`, and `verified_run.build_argv` hard-codes `[interp, "-s", script]`, so `-X pycache_prefix=` cannot reach the gate. It needs a launcher change, which means a new `LAUNCHER_SHA256` and a re-run of `harden-hook-env.sh`. It is carried forward below. The validator was not weakened.

**R5-T3 (done).**
- `run_stop` no longer reads `CLAUDE_CODE_ENTRYPOINT` or `CHANGE_IMPACT_GATE_SKIP_HEADLESS`. §8.2 is superseded, and `SKIP_HEADLESS_VAR` is gone.
- `test_gate_stop::headless_env_never_skips_stop` was written red first. It checks that a Stop with both variables set, or only the skip variable, in the process env still blocks, and that no `skipped_headless` row is ever written.
- A uid-501 headless `claude -p` with an open planned dependent is blocked once per turn chain (§7.1). It never loops.

**Installer and ctl details recorded here:**
- Root mode refuses unless `$0` is `/usr/local/governance-lib/install-change-impact-gate.sh`, the frozen copy (§11.1, C-1).
- `--check [--repo DIR] [--u-dir DIR] [--commit SHA]`. `--repo` defaults to the repo containing the script (§19.5). `--commit` stages from verified git objects through `"${G[@]}"` and OBJVERIFY, which is the root-mode path, run as alice.
- In `--check`, the R4-H1 lines run `/usr/bin/sudo -u alice` as alice. sudoers requires no password when the target user is the invoking user, and there is no change of privilege.
- A failure before the first install write changes nothing. A failure after it restores the state the run started from (`restore_previous`, §19.14).
- `smoke.py --latency N` implements 10(e), with a p95 under 100 ms through the `--commands-from` command line.
- The builder and smoke file names appear literally only in their R4-H1 invocations. Elsewhere they go through `$BSC` and `$SMK`, as the R4-NC and R4-H1 static scans require.
- Smoke test 11 uses `docker stop smoke-web-1 smoke-db-1`. Departure 12 (`fb38c33`) made `docker stop smoke-a smoke-b` BROAD, because those names are not persistent. Compose-style names stay HIGH, and the two-target `--target` assertion is unchanged.

**Observed, not changed (gate behaviour, outside T15):** the SessionStart denial cross-check (`_denial_items`) counts an entry as following a denial only when `created_at > ts`. Both timestamps have one-second resolution, so a ledger `add` in the same second as its denial is listed as "no ledger entry followed". `smoke.py` waits for the next second. Real sessions are not affected, because a denial and the agent's next Bash call are never in the same second.

**Carried forward:**
- [x] Root-owned pycache for the gate (Departure 10) needs a launcher change, a new `LAUNCHER_SHA256` and a `harden-hook-env.sh` re-run (§19.x). Done in Revision 5.3 (§19.13); in effect on a host once its V-7b upgrade has run.
- [ ] Measure VERIFY 10(e) latency through the real command line at install time, on a quiet machine: under a high load average the `test_perf` and `test_fuzz` budgets fail whatever the commit.

---

## 19.13 Revision 5.3 — V-7b bytecode cache, host-derived allowlist, second-workstation deploy (binding; supersedes §19.12 where they conflict)

It implements the V-7b design (option 2, every host).

**Why (V-7b finding).** Apple CLT `/usr/bin/python3` 3.9.6 sets `sys.pycache_prefix=$HOME/Library/Caches/com.apple.python` unless `-I` or `-E` is given. The launcher runs targets with `-s`, not `-I`. Every governance hook therefore read bytecode from a user-writable directory, and a planted pyc there ran in place of the root-owned source (`scripts/tests/test_verified_run_pycache.py`, the pyc_poc regression). An empty `PYTHONPYCACHEPREFIX` pin does not help, because it falls back to the same default.

**Launcher.** `scripts/verified_run.py`, sha256 `3d1b251a7d7a2d7075f20457d76bd0925a8d781d04be347f7469148c99884438`:
- drops any inherited `PYTHONPYCACHEPREFIX` and `PYTHONDONTWRITEBYTECODE`;
- sets `PYTHONPYCACHEPREFIX=/usr/local/governance-lib/pycache` for every child;
- runs `/usr/bin/python3` targets as `-s -X pycache_prefix=/usr/local/governance-lib/pycache <script>`.

Every installer pins it: harden, the second-workstation installer and the gate installer (`LAUNCHER_SHA256`). The gate installer keeps the V-7 sha as `LAUNCHER_PREV_SHA256`. `--check` reports it as `PENDING launcher …`, and root mode refuses it.

**Root-owned cache.** `scripts/governance_pycache.py` (sha256 `45d70884…aad0`) is the one shared step. The gate installer embeds its `PYCACHEBUILD` block byte-identically, and a test enforces this.
- Behaviour:
  - `build <prefix> <prefix_uid> <src_uid> <root>...` compiles only regular files owned by `src_uid` and never follows symlinks;
  - it skips test dirs and the prefix itself;
  - it chowns everything under the prefix to root:wheel, go-w, and removes symlinks inside it.
- Who builds what:
  - harden and the second-workstation installer build `@stdlib $LIB @venv $GOV`;
  - the gate installer builds `$GOV` after it installs the gate files, then VERIFY checks the four imported modules' pycs plus `smoke.py --pyc-probe "$GOV" --prefix "$LIB/pycache"`.
- `--check` does the same in a run-dir cache made read-only.
- A pyc whose source changed is ignored by the import system and only costs latency.

**Managed env pin.** `PYTHONPYCACHEPREFIX=/usr/local/governance-lib/pycache` (non-empty). `hook_env_wrap.py --pin-upgrade` (sha256 `a1e7308b…690c`) changes that one key. It refuses unless every command is already in clean-env form and every empty pin is intact.

**Upgrade.** `harden-hook-env.sh --upgrade-v7b [SRCDIR]` and `install-second-workstation-core-guards.sh --upgrade-v7b`, as root from a frozen copy. Each one:
1. pin-checks the files and backs up `pre-v7b.<ts>`;
2. installs the launcher;
3. builds the cache;
4. installs the pin-upgraded managed settings.

`--check-v7b` is the no-sudo dry run and refuses uid 0. `SRCDIR` lets the install stage from a reviewed worktree instead of the default checkout. Pins decide.

**Allowlist from the target host (supersedes §19.12 "Drift").** `VAL_ENV` is gone. `host_env()` copies the fixed `env -i` words from the host's own launcher-routed governance commands, excluding gate hooks, and they must all agree. `validate()` requires the candidate's allowlist to equal the live one. `build()` refuses a host with no hardened command. Each host gets its own `TMPDIR`, `PATH` and baked settings env; a candidate built with one host's `TMPDIR` for another host fails `second_workstation_env_copied_from_host`.

**Second workstation.**
- Shared modules:
  - a second workstation's governance dir holds only the core guards;
  - the gate imports `stop_chain` (Stop walk) and `text_masking`, so its Stop check would fail open there;
  - `install-second-workstation-core-guards.sh` now installs both, pinned to the sha256 of the copies this repo ships in `guards/`, 0644, on a fresh install and in `--upgrade-v7b` before the cache build;
  - the gate installer refuses a host without them in root mode;
  - `--check --shared-dir DIR` may borrow pinned copies (a `PENDING shared modules` line).
- Bundle install: the gate installer's root mode takes `<COMMIT> [--repo DIR]`, where DIR is a clone of the reviewed git bundle. OBJVERIFY hash-verifies every blob against the commit, so DIR is not trusted.

**What the dry runs report (as the governed user, no sudo).**
- harden `--check-v7b`: the count of managed commands and env keys (each must be unchanged), the pycs built, and how many hooks give identical, different or nondeterministic results through the staged launcher (a hook whose output varies run to run, with the same rc, is nondeterministic, not a failure);
- gate `--check --commit` (on a second workstation also `--repo <bundle clone> --shared-dir`): every check PASS, the pyc probe PASS;
- the end state on a copy (V-7b pin plus gate): every command in clean-env form, every governance command through the launcher, VALIDATOR PASS, and a revert that is deep-equal to the input.
- Latency: measure the median of a full hook through the real command line on a quiet machine. A cold V-7b run (no pyc yet) is slower than a warm one, and a high load average inflates every variant, so a run under load is not a measurement.

**Order on each host:** the V-7b upgrade, then the gate install. VERIFY 10(e) latency is taken at install time on a quiet machine.

---

## 19.14 Revision 5.4 — fixes from the review of a25efb8 (binding; supersedes §19.12 and §19.13 where they conflict)

Tag `[REVIEW-a25efb8]`. Reviews: CISO (APPROVE WITH CONDITIONS), adversarial (NEEDS CHANGES), QA (SIGN-OFF WITH CONDITIONS). The review records are not shipped; their findings and the fixes are below.

**Pins after the fixes.** Historical: the values this section first recorded (`6d73b781…`, `9b255122…`, `0666905c…`) were superseded by later reviews. The current pins are the sha256 of the shipped files and live in the installers: `LAUNCHER_SHA256` in `scripts/install-change-impact-gate.sh` and the `PINS` list in `scripts/harden-hook-env.sh` (`verified_run.py` `d7933f37…`, `hook_env_wrap.py` `38863aa4…`, `governance_pycache.py` `c7e71523…`). `python3 scripts/repin-installers.py --check` verifies them.

The gate installer keeps `LAUNCHER_PREV_SHA256` as the V-7 launcher (`e1dc8b83…e547`, which an earlier install leaves in place), so `--check` reports it as PENDING.

**Root bytecode cache (CISO H1).** `pcb_build` no longer checks a path and then compiles it by path.
- Each root is opened from `/` one component at a time with `O_NOFOLLOW`. Every subdirectory and source file is opened relative to an already verified directory fd.
- `fstat` on the same fd must show the right type, the source uid, not group- or world-writable, and (for files) one link.
- The source is compiled from the bytes read from that fd (`compile` plus `_code_to_timestamp_pyc`).
- The pyc is written by fd into the prefix as a temp file plus rename.
- `scripts/tests/test_governance_pycache_race.py` turns the CISO race simulation (an ancestor swap, and a file swap, after the check) into tests that were red on `a25efb8`.
- A user-owned `.pytest_cache` directory inside a root-owned governance dir is now skipped. It holds no sources.

**Root writes in harden and the second-workstation installer (CISO H2).** Every root write goes through `SAFE_COPY_PY` (SAFEIO, byte-identical to the gate installer's). This covers the upgrade, the fresh install and the revert. The destination directory must be owned by the expected uid; for `~/.claude/settings.json` that is alice.

**V-7b upgrade (CISO L2, adversarial F5).**
1. The upgrade order is: shared modules (second workstation only), cache, launcher, managed pin.
2. A post-verify then checks:
   - the launcher pin;
   - the managed file is byte-identical to the staged pin upgrade;
   - a current root-owned pyc exists for the guard;
   - `destructive_action_guard.py` through the new launcher allows `ls` with rc 0 and no output;
   - it denies the control with `"permissionDecision": "deny"`.
3. Any failure restores the `pre-v7b.<ts>` backups (launcher, managed settings, and on the second workstation the shared modules), then exits 1.

**Gate installer.**
- **Restore, not uninstall (F1, F9, F2).** On any failure after the first install write, or on INT, TERM or HUP, the installer restores the state the run started from. That state is `BACKUP` (now rewritten every run) plus the snapshotted gate files, ctl and sentinel.
- **Timing is advisory.** Latency and the pyc timing comparison only WARN, with the load average, via smoke exit code 3. Correctness checks still block.
- **Emergency shadow (F10).** A re-run keeps an emergency shadow unless `--live` is given.
- **Shared modules (M1).** They are copied only if the parent dir and the file pass the ownership checks, the file has one link, and its sha256 matches the pin.
- **Manifest pins (L1).** Every staged manifest file must match `MANIFEST_SHA256`.
- **Arguments (F6, F8).** A trailing value option is a usage error, and extra operands are refused, in the installer, ctl, harden and the second-workstation installer.

**Structural gate identity (F3).** `strip()`, the revert filter and ctl `--status` identify gate hooks by their generated form with any plain `env -i` allowlist. `--revert` and a re-install therefore still work after a harden re-run changes the allowlist. The validator still requires the exact host allowlist and reports any stale gate hook.

**Other fixes.**
- `--pin-upgrade` refuses duplicate JSON keys (F4).
- Its invariant is a real check, not an assert, and a failed write leaves no file (H-2, H-3).
- `harden --revert` states that it removes the gate hooks and the V-7b pin (F11).
- `run_all.sh` runs the T15 suites (H-1).

**Timing tests.**
- Below a 1-min load of 2.0 every in-suite bound is asserted as written.
- Above that load the bound scales by load / 2.0, and a `TIMING` line names the load, the factor and the bound used (`_harness.load_scaled`, `tests/test_timing_load.py`).
- A machine slower than the reference scales the bound by yardstick time / `YARDSTICK_REF_MS` as well (a fixed regex and string workload, best of 7 runs), multiplied with the load factor under the same 8x cap. At reference speed or faster the bound is asserted as written.
- Scaling by load / cpu_count would leave the bounds unscaled on a many-cpu host at loads where the base already fails, so the quiet threshold of 2.0 is used instead.
- A measurement over its bound is taken again, at most 3 times in total (`_harness.assert_within`, used by every timing case; it replaces the best-of-3 of `test_fuzz` and `test_bypass_classes` and the single repeated round of `test_perf`). The case passes only if one measurement is within the bound, so a stall on a shared machine does not fail it and a slower gate, over the bound on every attempt, still does. No bound, reference or cap changes.
- A retry waits 0.25 s, re-reads the load and re-measures the yardstick next to the measurement it judges; the per-process yardstick is left alone.
- Every miss prints a `TIMING-RETRY` line with the label, the attempt, the measurement, the bound, the load and the yardstick, whether the case then passes or fails. `run_all.sh` prints the `TIMING`, `TIMING-RETRY` and `PERF` lines, and `tests/test_script_suites.py` reports them in the pytest warnings summary, so a green CI log shows the scale, the measured latencies and every retry.

**Carried forward:**
- [ ] Re-run `test_fuzz`, `test_perf` and `test_bypass_b3r2` on a quiet machine (load below 2) to assert the unscaled bounds.

## 19.15 Revision 5.5 — live-proof fixes and the review of 3d59a5b (binding; supersedes §7.3, §19.13 and §19.14 where they conflict)

Tag `[T18-FIX]`. Reviews: CISO and adversarial (records not shipped). Both findings come from a live proof of an install.

**Search evidence (§7.3, amended).** A session could be blocked at every Stop: it recorded one `--searched` value that joined three searches with `;`, while the command it actually ran had `echo "…exit=$?"` helpers between them plus a `memory_recall` MCP call, and no resolution path applied.
- Each `--searched` value is split into parts on top-level `;`, `&&`, `||` and newlines. A pipe stays inside its part. Repeated `--searched` flags each give their own parts.
- `echo`, `printf`, `true` and `:` helper parts are ignored on both sides, and so are redirection words (`2>/dev/null`, `2>&1`, `&>/dev/null`).
- A shell part is evidenced when its canonical segments appear, contiguously, in a Bash command that ran this session and was not refused.
- A part whose head names a tool (`memory_recall "q"` matches `memory_recall` or `mcp__<server>__memory_recall`) is evidenced by an executed call of that tool whose input contains the rest of the part.
- An applied entry is evidenced when it has at least one part and every part is evidenced. A part that matches nothing that ran is fabricated, and the block names it.
- `impact_ledger.py update --entry E --searched … --search-summary …` re-records the search of an open entry, applied or not. The old search is kept in the entry `history` (`searched_replaced`).
- `impact_ledger.py close --entry E1 --superseded-by E2` closes E1 when E2 is valid, is not abandoned, is not itself superseded and covers every E1 target. E1 must have no planned dependent. The Stop gate then checks E2's search instead of E1's, counts E2 as applied, and still checks E1's dependents.
- The deny template and the Stop block message say that `--searched` is repeatable, takes one exact command per flag, copied verbatim, and name both repair paths.

**Test isolation.** The T13 mutation run stubs every `-> bool` function. That includes `compute_test_mode` and `_under`, and with them stubbed off the ledger and gate suites would write fixture ledgers and shadow rows into the real `~/.claude/state`. (`--check` is not affected: its `--full` smoke runs the staged gate under an isolated home.)
- `isolation_guard` in `impact_ledger.py` and the gate is not a predicate. With `CHANGE_IMPACT_TEST_HOME` set, the state home must be that directory and never the pw home.
- Otherwise the ledger CLI exits 1 and writes nothing, and the gate denies `--pre`, passes `--stop` and writes no row.
- Production hooks run under `env -i` with a fixed allowlist and never carry the variable.

**Installer, ctl, harden and the second-workstation installer (CISO N1, N2, N4; adversarial N1–N5).**
- Removals and directory ownership under `~/.claude` go by fd. `SAFEOP` (`unlink`, `sweep`, `setdir`, `chowntree`) is byte-identical in the four root scripts, as `SAFEIO` is: unlinkat, fchown and fchmod under a parent opened from `/` with `O_NOFOLLOW`, with the parent owner checked on the fd.
- Restore order: previous files go back first, then the settings. Files new in the run are removed only after the settings are back. A failed settings restore stops the restore (rc 2), leaves the new files for the hooks still registered, and prints the emergency `--shadow` / `--revert` steps.
- `fail` ignores INT/TERM/HUP while it restores. An ERR trap and an EXIT net restore any exit after the first install write that did not reach `DONE=1`.
- `--upgrade-v7b` rolls back on INT/TERM/HUP from the first change until post-verify passes, and the rollback ignores further signals.
- `_gate_mode` accepts only the host allowlist shape: names `[A-Z_][A-Z0-9_]*`, no loader or startup variable (`PYTHON*`, `DYLD_*`, `LD_*`, `BASH_ENV`, `ENV`, `BASH_FUNC*`, …), no duplicate name, the fixed keys present, `HOME=/Users/alice` first. Any other gate-shaped hook is kept and reported, never stripped silently. `host_env` applies the same rule.
- Timing: the load scale is capped at 8x, and the `TIMING` line says when the cap applied.

## 19.16 Revision 5.6 — review of 3a9459f (binding; supersedes §19.15 where they conflict)

Tag `[REVIEW-3a9459f]`. Reviews: CISO (APPROVE WITH CONDITIONS) and adversarial (PASS WITH NOTES); records not shipped.

**Second-workstation revert ownership (CISO R1).**
- `chowntree` is gone. `SAFEOP chownfiles` hands back only the listed names (`$GUARDS $SHARED`).
- Each name must be a regular file with one link, owned by root, and is checked on the fd it is chowned through. A hardlink, symlink, directory or foreign-owned file is skipped and reported (`CHOWN SKIPPED`).
- Then `setdir` hands `$GOV` back. Nothing is walked recursively.
- The gate installer, ctl and harden have no recursive chown under `~/.claude`.

**Search evidence (CISO R2; adversarial D1–D3).**
- At least one evidenced part must name the target: an identifier from the target string (`target_idents`: the object, its path basename, dotted and slash components, a named host; at least 4 chars, not generic). The match is against the part itself, or the input of the tool call that evidenced it. Generic parts (`ls`, `launchctl list`) alone block. The block message states the rule.
- A tool part's argument must equal the call's `query`/`q`/`pattern` token-wise after normalisation. A bare tool name is never evidence.
- A shell part must appear inside one pipeline of the executed command, never across `;`, `&&` or `||`.
  - A pipeline after `||` never counts.
  - One after `&&` counts only when every separator in the command is `&&` or `|` and the result is not an error.
  - Spaced redirections (`2> /dev/null`) are ignored like joined ones.
- `update --searched … --search-summary …` also works on a closed entry, audit-logged in its history. Any other update to a closed entry is still refused.

**Test isolation (CISO R3, R4).**
- A refusal on `--stop` still passes, under the §1 internal-error rule. It writes a stderr line and one `isolation_refused` shadow row into the test home, never into the real one.
- Test mode without a usable `CHANGE_IMPACT_TEST_HOME` resolves to a fresh per-process `change-impact-isolated-<uid>-<random>` path under the temp dir, never the pw home.

**Restore (adversarial N1, N2, closing line).**
- A previous file that cannot be put back stops the restore before the settings (rc 3).
- Temp files are swept in `$GOV`, `$LIB` and the managed-settings dir.
- `fail` ends with `previous state restored` only on rc 0. Otherwise it ends with `EMERGENCY` (rc 2 and 3) or `RESTORE INCOMPLETE`.

**INFO, documented and not changed.**
- N6: `BACKUP` is taken from the step-3 read, so a concurrent harden run during the smoke steps would be overwritten.
- N7: the V-7b post-verify matches `"permissionDecision": "deny"` with the space. A compact-JSON guard would cause a false rollback, which fails closed.

## 19.17 Revision 5.7 — review of 1a48a56: dead ends fixed, false passes accepted (binding; supersedes §19.16 where they conflict)

Tag `[REVIEW-1a48a56]`. Reviews: adversarial (NEEDS CHANGES) and CISO (APPROVE WITH CONDITIONS); records not shipped.

- **Exempt targets (N1).** A target with nothing a search can name is exempt from the must-name rule (R2). That covers every `cmd:*` target, which is synthetic (a trigger id and a hash, or an unclassifiable command). It also covers any target whose identifiers are all placeholders: `self`, `root`, `local`, `localhost`, `unknown`, `any`, `all`, `sha…`, or hex of 8+ characters (`target_exempt`). An exempt entry still needs every part evidenced and at least one search-type part (`is_search_command`).
- **Redirections (N2).** The `&` in `2>&1`, `>&2`, `&>file`, `&>>file`, `<&0` and `>&-` is masked before separators are split. Output redirections and fd duplications, joined or spaced, are dropped from search parts.
- **No-match searches (N3).** A search-type part after `&&` counts when the command's result is exactly `Exit code 1` with no other output: no match is a result. Only a hook denial, a tool error, or other output with a non-zero exit makes it not run.
- **Block wording.** Each failing entry names each failing part and why:
  - it did not run (refused or denied, after `||`, or in a failed `&&` chain);
  - no command run this session matches it;
  - no part names the target;
  - no part is a search command.
  The message adds the repair command.

**Accepted residuals R6-\* (fix dead ends only).** The threat model is omission: an agent that skips the search, not one that forges evidence. A dead end blocks honest work; a false pass costs one unproven search. These vectors pass the Stop search check and are accepted, not fixed:

| ID | Vector (target `launchd:local:com.x.label` unless noted) | Why it passes |
|---|---|---|
| R6-1 | `exit 0; grep label ~/x` | the grep unit is unconditional; that `exit` ended the shell first is not visible |
| R6-2 | `grep label ~/x &` | a background job is a plain unit; its result is not awaited |
| R6-3 | `false && grep label ~/x \| cat` | a pure `&&`/pipe chain that exits 1 with no output counts as a no-match search (N3) |
| R6-4 | Built-in `Grep` with a `path` different from the recorded part | the fallback matches the pattern, not the path |
| R6-5 | `docker:srv1:api` (only short or generic name parts) | no identifier of 4+ non-generic chars, so the target is exempt from must-name (N1) |
| R6-6 | `cat <target file>` plus an unrelated search | the cat names the target; the search need not |
| R6-7 | `grep label /dev/null` | names the target and ran; the scope is not judged |
| R6-8 | `crontab -l # self` for `cron:local:self` | the target is exempt; `crontab -l` is a search-type part |

CISO conditions on 1a48a56:
- **S1:** `install-second-workstation-core-guards.sh --revert` hands `$GOV` back to alice, which would expose the gate's root-owned files. It now REFUSES while `change_impact_gate.py` is in the managed settings, and its message names `change-impact-ctl.sh --revert` (test `SecondWorkstationRevertGuard`).
- **S2:** this is the R2 residue. Search evidence is a matter of evidence quality, not access control, and items R6-4 to R6-7 are its accepted form.


## 19.18 Revision 5.8 — LIVE closed-entry defect, H-PKGMGR, CISO review of 8d1dd00 (binding; supersedes §19.17 where they conflict)

Tags `[LIVE-closed-entry]`, `[H-PKGMGR]`, `[CISO-8d1dd00]`. Review: CISO (REJECTED; conditions met below; record not shipped).

**The defect.** An entry closed by an explicit `close` (there is no auto-close in the ledger) could hold a dependent whose evidence the Stop check rejects (agent-typed evidence text). `update` refused every change to a closed entry, and `close --superseded-by` refused a closed entry, so every turn would block until the session ended.

- **(1) Prevent: provenance at update time.** `update … --state verified` (and re-evidence, below) runs the Stop check's own transcript scan over that one dependent (`_provenance_problem`: `TxScan` + `transcript_problems` with the entry viewed as open). If it reports "appears in a tool input" or "trivial or only reads a file written this session", the update is refused: "paste an excerpt of command OUTPUT, not text you typed". Any failure of the check itself (no transcript, import error) refuses nothing; the Stop check still applies.
- **(2) Repair: closed entries.**
  - A closed entry's already-verified dependent can be re-evidenced, with `--state verified` or with just `--dep N --verify-cmd … --evidence …` (an earlier `reverify` fix, merged). No other field may change; the entry stays closed; history records `re_evidenced`.
  - `close --superseded-by E<m>` is accepted on a closed entry, and on an abandoned one (which becomes closed: this is the only repair for "entry invalid: abandoned, but the gate allowed a call"). The successor must cover every target **and list every dependent by name**; the refusal names the missing dependents. The Stop check then checks the successor's search instead of the superseded entry's (`_search_by`). **Revised 2026-10-19 [REVIEW-364e4b0 H1]:** the superseded entry's own dependents are still checked. The 2026-10-06 hand-off (`_deps_by`) let an older successor's same-named verified dependent stand in for fabricated evidence of a later change (adversarial delta review of a261111..364e4b0; regression `test_closed_entry_repair::supersede_does_not_launder_evidence`, mutant `M-LIVE-DEPSBY`). Re-evidence is the repair for a dependent.
- **(3) Invariant (retrospective rule P8).** `tests/test_stop_repair_reachability.py` enumerates every reason the Stop check can emit from the gate's AST (problem tuples in `ledger_problems`, `transcript_problems`, `unverifiable_items`, the verified-branch reasons, `UNKNOWN_WRITES`, `ABANDONED_APPLIED`), never from a hand list. Each must map to a repair in `REPAIRS`; an unmapped reason fails. Each repair class is proven by a CLI sequence after which Stop passes (that suite, `test_closed_entry_repair.py`, `test_search_evidence.py`). The two "unverifiable" reasons block once and pass on the own-block retry.
- **(4) Repair printed per item.** Under each listed item the Stop block prints `repair: <exact command>` with the session key, entry and dependent filled in.

**H-PKGMGR (new HIGH family).** `corepack enable|disable|install|prepare`, `npm`/`pnpm` install-type verbs with `-g`, `--global` or `--location global`, and `yarn global add|remove|upgrade` are HIGH, target `tool:<host>:<mgr>-global`. Global removals stay BROAD `B-PKG` (§2.6). Why: `corepack enable` repoints the global pnpm/pnpx shims for every project.

**Kill probes (CISO B1, R1).** Only signal 0 is a probe, and only as the FIRST word after the head (bash takes only that as the sigspec; BSD pkill parses a signal only from argv[1]):
- `kill`: `-0`, `-SIG0`, `-s 0`;
- `pkill`: `-0`, `-SIG0` only. `pkill -s 0` restricts matches to this session and still kills; `pkill -l` (long output) and `-L` (lock the `-F` pidfile) still kill;
- `killall`: `-0`, `-SIG0`, and `-l` anywhere (it only lists signal names).
`--signal 0`, `kill -l $(…)` and a later `-0`/`-l` (`kill -TERM -0 $(cat …)`) are not probes (fail closed).

**Pidfile bound (CISO perf).** Per `kill $(…)` substitution only the first 8 pidfile tokens get the scratch-path exemption; later tokens are named without it (fail closed). Each token is resolved once per classify. The bodies of all `kill $(…)` substitutions in one command total at most 16384 chars; more (overlapping unclosed substitutions) is H-UNCLASSIFIABLE.

**Open residuals from the CISO review, awaiting a decision (not regressions; each was not HIGH at a261111 either).** R2 (`/tmp/supervisord.pid` and other non-daemon pidfiles in scratch), R3 (two-step and xargs pidfile kills), R4, R5 (`pkill --pidfile`), R6 (`pgrep`/`lsof` lookups of names outside `DAEMONS`), R7 (one `account:<host>:dscl-stdin` entry covers every later dscl stdin script on that host for the 24 h TTL). Not fixed in this release; the operator accepts or schedules each.

## 20. Revision 6 — W5: the actual-change check (#1) and the wider catalogue (#6) (binding; supersedes earlier sections where they conflict)

Tags `[W5-1]`, `[W5-6]`, `[W5-L2X]`. Source: the operator's ruling W5 (2026-11-22, "Patent now + build 1 and 6 now") and the operator's choice "Narrow exception (Recommended)" for how #1 reads launchd, cron and docker state (§20.3). This revision ships on its own branch and pull request and never rides a release train. Installing it on a hardened host is an operator step (§20.9).

### 20.1 Why

Until now the gate classified what a call *says* it will do. A change made in a form the classifier cannot see passed without a ledger entry: obfuscation (`L=launch; ${L}ctl bootout …`, base64 into sh), code-level HTTP, a script file run by name, a `.txt` script (§5 residual risks). The SessionStart line "denied … — no ledger entry followed (was the change made another way?)" could only ask the question.

Two gaps follow:
- **#1** checks the result instead of the command. At the first HIGH-class point of a session the gate fingerprints the protected targets. At every Stop it fingerprints them again. A changed target with no covering ledger entry blocks Stop, however the change was made.
- **#6** widens the HIGH catalogue to the destructive verbs of cloud, cluster, infrastructure-as-code, datastore, registry and secret-vault CLIs, and git branch deletion. Until now `kubectl`, `terraform`, `ansible` and `gcloud` appeared only as wrapper heads, whose arguments are scanned as text (`_ARGV_EXECUTORS`, `_CONTAINER_HEADS`); nothing classified their own verbs.

### 20.2 #6: wider HIGH catalogue `[W5-6]`

Every family below is a Bash HIGH family. It also applies everywhere the Bash catalogue already applies: inside ssh payloads, `sudo`, `env`, `bash -c`, the python argv list form (`SEP`), script-shaped Write/Edit content (`S:` prefix, §16 H-5) and command-like MCP arguments (`M:` prefix, §16 M-4).

**Shared parsing rule.** After the tool's head word, read the following words of the same segment (`simple_args`, capped at 32). An option word starts with `-`. The options listed for each tool as *value options* consume the next word when written without `=`. Every other word is a *positional*. The step-7 drop (`--help`, `--version`, `--dry-run`) applies, and every family below also drops a match whose words include `--dry-run=<anything>`, or `-n` for `git push`.

Targets use kind `tool` (no new kind, so `impact_ledger.KINDS` is unchanged). Host attribution is the usual one (§2.2). Every object is lower-cased and keeps only `[a-z0-9._/@-]`; any other character becomes `_`.

| ID | Detection | Target | Positive controls (HIGH) | Negative controls (not HIGH) |
|---|---|---|---|---|
| H-CLOUD-CLI | **aws**: value options `--region --profile --output --endpoint-url --query --color --ca-bundle --cli-read-timeout --cli-connect-timeout`. Positionals 1 and 2 are *service* and *operation*. HIGH when the operation matches `^(delete|terminate|remove|deregister|detach|disassociate|revoke|stop|disable|purge|cancel|reboot|reset)(-|$)`, or the service is `s3` and the operation is `rm` or `rb`, or the operation is `mv`, or the operation is `sync` with `--delete` among the words. **gcloud**, **az**, **doctl**: value options `--project --zone --region --format --account --configuration --subscription -g --resource-group --context -t --access-token`. HIGH when one of the first 5 positionals is a *verb*: gcloud `delete stop disable reset suspend deprecate abandon-instances set-iam-policy`, or a positional starting `delete-`, `remove-` or `detach-`, or `remove`; az `delete remove stop deallocate disable purge revoke detach`, or starting `delete-` or `remove-`; doctl `delete del d rm remove destroy power-off shutdown detach`. | `tool:<host>:<cli>-<positionals up to and including the verb, joined by ->`. aws: `aws-<service>-<operation>` | `aws ec2 terminate-instances --instance-ids i-1` → `tool:local:aws-ec2-terminate-instances`; `aws s3 rm s3://b/k` → `tool:local:aws-s3-rm`; `aws --region us-east-1 rds delete-db-instance --db-instance-identifier x`; `aws s3 sync . s3://b --delete`; `gcloud compute instances delete vm1 --zone z` → `tool:local:gcloud-compute-instances-delete`; `az vm deallocate -g rg -n vm` → `tool:local:az-vm-deallocate`; `doctl compute droplet delete 123` → `tool:local:doctl-compute-droplet-delete`; `ssh srv4 'aws s3 rb s3://b --force'` → `tool:srv4:aws-s3-rb` | `aws ec2 describe-instances`; `aws s3 ls`; `aws s3 cp a s3://b/a`; `aws s3 sync . s3://b`; `aws sts get-caller-identity`; `aws ec2 terminate-instances --dry-run --instance-ids i-1`; `gcloud compute instances list`; `gcloud config set project p`; `az vm list`; `az login`; `doctl compute droplet list` |
| H-KUBECTL | Head `kubectl` (also after `k3s` or `microk8s`). Value options `-n --namespace --context --kubeconfig --cluster --user -l --selector -o --output -f --filename`. Positional 1 is the verb. HIGH when the verb is `delete`, `drain` or `cordon`, or the verb is `scale` and the words include `--replicas=0` or `--replicas 0`. | `tool:<host>:kubectl-<verb>-<positional 2 with / as ->`, or `kubectl-<verb>` without one (`kubectl delete -f x.yaml`) | `kubectl delete pod web-1 -n prod` → `tool:local:kubectl-delete-pod`; `kubectl drain node-a --ignore-daemonsets` → `tool:local:kubectl-drain-node-a`; `kubectl cordon node-a`; `kubectl scale deployment/web --replicas=0` → `tool:local:kubectl-scale-deployment-web`; `kubectl -n prod delete -f app.yaml` → `tool:local:kubectl-delete` | `kubectl get pods`; `kubectl describe node node-a`; `kubectl uncordon node-a`; `kubectl scale deploy web --replicas=3`; `kubectl delete pod x --dry-run=client`; `kubectl logs web-1` |
| H-HELM | Head `helm`. Value options `-n --namespace --kube-context --kubeconfig`. HIGH when positional 1 is `uninstall`, `delete`, `del`, `un` or `rollback`. | `tool:<host>:helm-<positional 2>`, else `helm-unknown` | `helm uninstall web -n prod` → `tool:local:helm-web`; `helm rollback web 3` → `tool:local:helm-web`; `ssh srv4 helm delete api` → `tool:srv4:helm-api` | `helm list`; `helm status web`; `helm upgrade --install web ./chart`; `helm uninstall web --dry-run` |
| H-TERRAFORM | Head `terraform` or `tofu`. A leading `-chdir=DIR` is skipped and remembered. HIGH when positional 1 is `destroy`; or positional 1 is `apply` and the words include `-destroy` or `--destroy`; or positionals 1 and 2 are `state rm`. | `tool:<host>:terraform-<basename of DIR, else of the payload cwd (local) or unknown (remote)>` | `terraform destroy -auto-approve` (cwd `/Users/alice/Code/infra/web`) → `tool:local:terraform-web`; `terraform -chdir=envs/prod apply -destroy` → `tool:local:terraform-prod`; `tofu state rm aws_instance.x` | `terraform plan`; `terraform plan -destroy`; `terraform apply`; `terraform state list`; `terraform destroy --help` |
| H-WRANGLER | The word `wrangler` (also after `npx`, `pnpm`, `bunx`, `yarn`). HIGH when one of the first 4 positionals is `delete`. | `tool:<host>:wrangler-<positionals up to and including delete, joined by ->` | `wrangler delete` → `tool:local:wrangler-delete`; `npx wrangler kv namespace delete --namespace-id 1` → `tool:local:wrangler-kv-namespace-delete`; `wrangler r2 bucket delete media` → `tool:local:wrangler-r2-bucket-delete` | `wrangler deploy`; `wrangler kv namespace list`; `wrangler delete --dry-run`; `wrangler tail` |
| H-REDIS-FLUSH | (i) `(?<![\w.-])(redis-cli|valkey-cli|keydb-cli)(?![\w-])[^\n;&|]{0,400}?(?<![\w-])(flushall|flushdb)(?![\w-])`, or a segment headed by one of those CLIs whose piped chain (`_piped_chain`, on the unmasked command) contains `flushall` or `flushdb` as a word. | `tool:<host>:redis-<flushall|flushdb>` | `redis-cli FLUSHALL` → `tool:local:redis-flushall`; `redis-cli -n 2 flushdb`; `docker exec cache redis-cli FLUSHALL`; `echo FLUSHDB \| redis-cli`; `ssh srv4 'valkey-cli flushall async'` → `tool:srv4:redis-flushall` | `redis-cli ping`; `redis-cli info keyspace`; `grep FLUSHALL notes.md`; `redis-cli --scan --pattern 'x*'` |
| H-MONGO-DROP | A segment headed by `mongo` or `mongosh` whose own text, heredoc body or piped chain (unmasked) contains `dropDatabase`, `dropCollection` or `\.drop\s*\(`; or a segment headed by `mongoimport` or `mongorestore` with `--drop` among its words. | `tool:<host>:mongo-drop` | `mongosh app --eval 'db.dropDatabase()'` → `tool:local:mongo-drop`; `mongosh --eval "db.users.drop()"`; `mongorestore --drop dump/`; `mongoimport -c users --drop f.json`; `mongosh <<'EOF'` with `db.x.drop()` in the body | `mongosh --eval 'db.users.find()'`; `mongoimport -c users f.json`; `mongodump --db app`; `cat <<'EOF' > notes.md` with `db.x.drop()` (data heredoc) |
| H-NPM-UNPUBLISH | `(?<![\w.-])(npm|pnpm|yarn)` SEP LOPTS `unpublish(?![\w-])` | `tool:<host>:npm-unpublish-<first positional after unpublish, or all>` | `npm unpublish my-pkg@1.0.1` → `tool:local:npm-unpublish-my-pkg@1.0.1`; `npm unpublish my-pkg --force`; `pnpm unpublish` → `tool:local:npm-unpublish-all` | `npm publish`; `npm view my-pkg`; `npm unpublish my-pkg --dry-run`; `npm deprecate my-pkg@1 "x"` |
| H-VAULT-DELETE | **infisical**: positionals 1 and 2 are `secrets delete`. **vault**: value options `-address -namespace -mount`; positionals `kv delete`, `kv destroy`, `kv metadata delete`, `delete`, or `secrets disable`. | `tool:<host>:infisical-secrets-delete`; `tool:<host>:vault-<positionals of the verb joined by ->` | `infisical secrets delete API_KEY --env=prod` → `tool:local:infisical-secrets-delete`; `vault kv delete secret/app` → `tool:local:vault-kv-delete`; `vault kv metadata delete secret/app` → `tool:local:vault-kv-metadata-delete`; `vault secrets disable kv2` → `tool:local:vault-secrets-disable` | `infisical secrets get API_KEY`; `infisical secrets list`; `vault kv get secret/app`; `vault kv put secret/app a=b`; `vault status` |
| H-GIT-PUSH-DELETE | Head `git`; value options `-C -c --git-dir --work-tree`. Positional 1 is `push`. HIGH when the words after `push` include `--delete`, `-d` (or a short-option cluster containing `d`), `--prune` or `--mirror`, or a positional after the remote starts with `:` (a delete refspec). | One per deleted ref: `tool:<host>:git-push-delete-<remote>/<ref>` (remote = the first positional after `push`, else `default`); `--prune` and `--mirror` give `<remote>/prune` and `<remote>/mirror` | `git push origin --delete feat/x` → `tool:local:git-push-delete-origin/feat/x`; `git push origin :old` → `tool:local:git-push-delete-origin/old`; `git push -d origin a b` → two targets; `git push --prune origin` → `tool:local:git-push-delete-origin/prune` | `git push`; `git push origin main`; `git push -u origin feat/x`; `git push origin main:main`; `git push --dry-run origin :old`; `git push -n origin :old` |

**Labels and hints (§6.2.1).** Every new ID has a LABEL and a HINT:
- H-CLOUD-CLI: what runs on or reads from the resource (DNS records, load balancers, backups, jobs, other accounts' IAM), from the provider's console or `describe`/`list` output before and after.
- H-KUBECTL: workloads scheduled on the node or selected by the resource, services and ingresses that route to it, PodDisruptionBudgets.
- H-HELM: the release's services, jobs and PVCs (`helm get manifest <release>`), and what calls them.
- H-TERRAFORM: every resource in the state (`terraform state list`), and what outside the state points at them (DNS, peered networks, other stacks' remote state).
- H-WRANGLER: routes, custom domains and Workers bound to the resource (`wrangler.toml` bindings).
- H-REDIS-FLUSH: every client of that Redis database: sessions, queues, caches, rate limits.
- H-MONGO-DROP: services and jobs that read the database or collection, and the latest backup.
- H-NPM-UNPUBLISH: packages and lockfiles that pin the version (`npm view <pkg> dependents`).
- H-VAULT-DELETE: every .env render, launchd job and service that reads the secret by name (`grep -rn '<NAME>'`).
- H-GIT-PUSH-DELETE: open pull requests from the branch, CI and deploy jobs that track it, other clones.

**Keyword fail-closed (§16 H-8, R4-NF).** `KEYWORD_CLASS` gains, after the existing entries: `kubectl helm terraform tofu wrangler gcloud doctl` (class `cloud`), `flushall flushdb dropDatabase mongosh` (class `datastore`), `unpublish` (class `registry`) and `infisical` (class `vault`). `aws`, `az` and `vault` are left out: they are too common as plain words (an Obsidian vault, a hostname) and a classifier exception is the only time this list is read.

**Explicit non-triggers (§2.8 amended).** `git push` stays a non-trigger except the forms above. Read-only verbs of every tool above stay non-triggers. `terraform apply` without `-destroy` stays a non-trigger (a plan-reviewed apply is the tool's normal path; the operator can promote it later).

**Tests.** `test_classifier.py`: every positive (exact trigger_id and exact targets) and negative control in the table, plus for each new ID: the ssh form, the `sudo` form, the python argv list form, and the `S:` script-content form. `test_bypass_classes.py`: each new ID joins the `{P}` wrapper-prefix matrix. HINT_IDS and the LABELS check gain the new IDs. **Mutants:** M-D1/M-D2/M-D7 cover the new IDs automatically. M-W5-6a…: for each new family, its verb test is inverted (`not` inserted), one mutant per family, killed by its positive controls. M-W5-6k: the `--dry-run=` drop removed, killed by `kubectl delete pod x --dry-run=client`.

### 20.3 The probe exception to L-2 `[W5-L2X]`

§16 L-2 forbids every runtime module from importing `subprocess` or calling `os.exec*`. Launchd job state, the user crontab and docker container state are readable on macOS only by running `launchctl`, `crontab` and `docker` (`/usr/lib/cron/tabs` and `/private/var/at/tabs` are root-only 0700; there is no docker state file). The operator chose a narrow exception (2026-11-22, "Narrow exception (Recommended)"):

- **One module, `change_impact_probe.py`, is the only runtime file that may import `subprocess`.** Every other runtime file keeps L-2 unchanged, and `test_py39.py` keeps scanning them.
- **A fixed table.** `PROBES` maps a probe name to a literal argv whose first element is an absolute path:

  | Probe | argv |
  |---|---|
  | `launchd-list` | `/bin/launchctl list` |
  | `launchd-disabled` | `/bin/launchctl print-disabled gui/<uid>` |
  | `crontab` | `/usr/bin/crontab -l` |
  | `docker-ids` | `<docker> ps -aq --no-trunc` |
  | `docker-inspect` | `<docker> inspect --format <FMT> <id>…` |
  | `alf-global`, `alf-block`, `alf-stealth` | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` / `--getblockall` / `--getstealthmode` |

  `<uid>` is `os.getuid()` as an integer. `<docker>` is the first existing file of `/usr/local/bin/docker`, `/opt/homebrew/bin/docker`, `/Applications/Docker.app/Contents/Resources/bin/docker`, `/usr/bin/docker`. `<FMT>` is a literal constant. `<id>` values must match `^[0-9a-f]{64}$` (at most 500 of them, else the docker source is `unavailable`). No other value reaches an argv.
- **One call site.** The module calls `subprocess.run` exactly once, with `shell=False`, `stdin=DEVNULL`, captured output, `close_fds=True`, `cwd="/"`, `timeout=2.0` (3.0 for the docker probes), and `env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": <gate home>, "LANG": "C"}` (`probe_env`). The docker probes also get `DOCKER_HOST=unix://<socket>` (the first existing socket of `~/.docker/run/docker.sock` and `/var/run/docker.sock`; with neither, docker is unavailable) and `DOCKER_CONFIG=/var/empty`, so a selected remote context (`ssh://`, `tcp://`) or a credential helper is never used and no network call is made (review W5 M2). Every probe of one fingerprint shares one deadline: 2.5 s in `--pre`, 5 s at Stop; a probe that would start past it is unavailable (review W5 M1). Output over 4 MiB, a timeout, a missing binary or any exception makes that source `unavailable`; the probe never raises.
- **Test binaries.** Only in test mode (§16b R4-H3: the gate is not running from the installed dir) the environment variable `CHANGE_IMPACT_TEST_PROBE_DIR` replaces each binary with `<dir>/<basename>`; in test mode without it every source is unavailable, so a test run never runs a real binary. In installed mode it is never read.
- **Static enforcement** (`test_probe_static.py`): the AST of `change_impact_probe.py` has exactly one `subprocess.run` call; its keywords are as above (`shell` absent or the constant `False`); `PROBES` is a dict literal whose values are lists of string constants (plus the named placeholders), each first element in the allowlist above; no `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `eval`, `exec`, `compile` or `__import__`; and `test_py39.py`'s RUNTIME list holds every other runtime module (the classifier, the ledger, the gate and the new `change_impact_fingerprint.py`, which runs programs only through the probe), so the L-2 scan of them is unchanged; no runtime module but the probe imports `subprocess`. **Mutants:** M-W5-L2Xa `shell=True`; M-W5-L2Xb a `PROBES` entry `["/bin/sh", "-c", "x"]`; M-W5-L2Xc a second `subprocess` call; M-W5-L2Xd the test-mode check on `CHANGE_IMPACT_TEST_PROBE_DIR` removed (killed by an installed-mode case that sets it and expects the real path); M-L2 (existing) still applies to the other modules.

Residual risk (stated): the probes run binaries an agent running as the same user could replace (the docker CLI lives in `/Applications/Docker.app`, owned by the user). A replaced binary can hide a change from #1; it cannot escalate, because the gate runs as the same user. This is the omission threat model of §5, not an adversarial one.

### 20.4 #1: what is fingerprinted `[W5-1]`

Only local state is fingerprinted. Remote hosts are never contacted (no network call is made). Every path below is relative to the gate home (`CTX.home`, which is the test home in test mode).

**Files.** For each file: `sha256` of its bytes (files up to 4 MiB; a larger file uses `size:mtime_ns`), plus its mode bits, uid and gid. A file the gate cannot read is fingerprinted by `lstat` alone (`unreadable:<size>:<mtime_ns>:<mode>:<uid>`). An absent file is `absent`. A symlink is fingerprinted by its link text, not followed. `~/.claude/settings.json` and `~/.claude/settings.local.json` are hashed after parsing as JSON and dropping the top-level `permissions` key (permission rules that Claude Code writes when the operator approves a prompt must not block Stop); a file that does not parse is hashed raw.

| Class | Paths (directories are read one level deep unless stated) |
|---|---|
| ssh | `~/.ssh/authorized_keys`, `authorized_keys2`, `config`, `rc`, `~/.ssh/config.d/`, `~/.ssh/id_*`; `/etc/ssh/sshd_config`, `/etc/ssh/ssh_config`, `/etc/ssh/sshd_config.d/`, `/etc/ssh/ssh_config.d/` |
| Claude settings and hooks | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `~/.claude/hooks/` (3 levels), `/Library/Application Support/ClaudeCode/managed-settings.json`, `/usr/local/governance-lib/`, `~/.claude/scripts/governance/` (top level, `*.py` and `*.sh` only; `__pycache__` and `*.pyc` skipped, because the gate writes its own bytecode there) |
| launchd plists | `~/Library/LaunchAgents/*.plist`, `/Library/LaunchAgents/*.plist`, `/Library/LaunchDaemons/*.plist` |
| cron files | `/etc/crontab`, `/etc/cron.d/` |
| firewall files | `/etc/pf.conf`, `/etc/pf.anchors/`, `/etc/csf/csf.conf`, `/etc/csf/csf.allow`, `/etc/csf/csf.deny`, `/etc/nftables.conf`, `/etc/ufw/user.rules`, `/etc/ufw/user6.rules`, `/etc/iptables/`, `/etc/fail2ban/jail.local`, `/etc/fail2ban/jail.d/` |
| system | `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/pam.d/`, `/etc/hosts`, `/etc/passwd`, `/etc/group`, `/usr/local/libexec/` |
| credentials | `~/.aws/credentials`, `~/.aws/config`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`, `~/.pgpass`, `~/.npmrc`, `~/.pypirc` |
| .env | In the payload `cwd` and in its project root (the nearest ancestor holding `.git`, stopping below the home dir): `.env` and `.env.*`, excluding the `DOTENV_EXCLUDE_RE` suffixes. Later HIGH points add the project dirs of their own `cwd`. |
| watched | Every `file:local:` target of a HIGH or TAMPER hit in this session, added at that hit's PreToolUse (before the call runs) |

Each file target is `file:local:<path>` lower-cased (`file_target`), the same string the classifier gives, so a ledger pattern written from a deny message matches it. A directory is listed at each fingerprint, so a file that appears in it later is a change from `absent`. At most 2,000 files are fingerprinted; past that the rest are skipped and the record says `truncated` (logged, not a block).

**Program state (§20.3 probes).**

| Source | State per target | A change is |
|---|---|---|
| `launchd-list` | `launchd:local:<label>` → `loaded` or `absent`. Labels starting `com.apple.`, `application.` or `anonymous.`, or holding `0x`, are skipped (macOS loads and unloads these on its own). | `loaded` → `absent` (bootout, unload, remove). `absent` → `loaded` is BROAD in §2.7 and is not a change. |
| `launchd-disabled` | the same target gains `,disabled` when print-disabled lists it as disabled | not disabled → disabled. Enabling is not a change. |
| `crontab` | `cron:local:self` → `sha256` of `crontab -l` output, or `absent` (exit 1 with "no crontab") | any difference |
| `docker-ids` + `docker-inspect` | `docker:local:<name>` → `<running|stopped|paused>:<id12>` for every container whose restart policy is not `no`, plus every watched `docker:local:` target. An `inspect` that exits 1 only with "No such object" lines (a `--rm` container gone between `ps` and `inspect`) keeps the lines it printed; any other failure is retried once, then docker is unavailable (review W5 M3). | was running → stopped, paused or gone; or the id differs (recreated); or gone. Starting a container is not a change. A container with restart policy `no` (a one-shot or test container) is not fingerprinted unless watched. |
| `alf-*` | `firewall:local:alf` → `sha256` of the three outputs; a failing probe is retried once, and one that still fails makes the source unavailable (never a half-read hash) | any difference |

**Watched program targets.** Every `launchd:local:`, `docker:local:`, `cron:local:` and `firewall:local:` target of a HIGH or TAMPER hit is also recorded at that hit's PreToolUse, with its state even when `absent`, so a denied target is always fingerprinted.

**Unavailable sources.** A source that is unavailable at the baseline is not compared (recorded in the record's `sources`). A source available at the baseline but unavailable at Stop gives one change on `<kind>:local:unavailable` (for docker: `docker:local:unavailable`): quitting Docker Desktop stops every container. A ledger pattern `docker:local:*` covers it.

### 20.5 #1: when the baseline is taken and where it lives

**The first HIGH-class point.** In `--pre`, once the overall level is `high` or `tamper` (including `H-UNCLASSIFIABLE`), before the mode is read and whatever the outcome (denied, allowed_covered, would_deny), the gate:
1. takes the ledger lock for the session key (`L.lock`, timeout 1 s);
2. if the session has no fingerprint record, takes the full fingerprint and saves it as the baseline;
3. adds this hit's watched targets that are not yet in the record, with their current state, and the project dir of this payload's `cwd` if new.

A failure at any step (lock timeout, unreadable record, probe error) logs a shadow row `fingerprint_error` and never denies or delays the call beyond the lock timeout. The baseline is taken before the HIGH call runs, so the call's own change is seen at Stop.

**Storage.** `~/.claude/state/impact-ledgers/fingerprints/<key>.json`, schema `change-impact-fingerprint/v1`, written like a ledger (`O_EXCL|O_NOFOLLOW` temp file at 0600, fsync, `os.replace`; directory 0700, owner-checked with `_check_dir`). It lives under the TAMPER path class (§2.3), so no Bash, Edit or Write call can change it without a TAMPER deny. It holds hashes, labels, container names and timestamps only, never file contents or command output. `prune()` deletes records older than 30 days. Fields: `schema`, `key`, `created_at`, `sources` (per source: `ok` or `unavailable: <why>`), `baseline` (target → state), `dirs` (the listed directories), `acknowledged` (target → `{state, entry, at}`), `last_check` (`{at, changed, uncovered: [targets]}`), `truncated`.

**Session key.** The ledger key (§3.4), so a subagent's change is checked against the root session's baseline.

### 20.6 #1: the Stop check

`--stop` now has two fast paths: with neither `impact-ledgers/<key>.json` nor `impact-ledgers/fingerprints/<key>.json` present it passes without importing anything. With a record present, after `ledger_problems` and before the transcript scan:

1. Take the current fingerprint of the baseline's sources, its directories and its targets.
2. **Changed targets** = targets whose state differs by the rules of §20.4 (for an `acknowledged` target, compared with the acknowledged state instead of the baseline).
3. For each changed target, it is **covered** when an entry of this session's ledger that is valid (`validate_entry` passes), not abandoned, created no more than 24 h ago (the ledger TTL), and with status `open` or `closed`, has a target pattern that matches it (`fnmatchcase`, as `entry_covers`). A closed entry counts here, unlike in `--pre`: closing an entry after its dependents are verified is the normal end of a change, and the change it covered stays covered.
4. A covered target is **acknowledged**: its current state and the entry id are recorded, so the same change does not need cover again after the entry's TTL, and a later different change to it is checked again.
5. An uncovered target adds one Stop item. Its entry field is the target and its problem is exactly `changed with no ledger entry: <before> → <after>` (states shortened to 12 characters; masked). It joins the existing block: the header stays `CHANGE-IMPACT LEDGER OPEN` (already an own-signature), and the repair line is `L add --session <key> --target '<target>' --change '<what changed and why>' --searched '<exact command>' --search-summary '<what you found>' --dep '<dependent>' (or --none-reason '<why nothing depends on it>'), or put it back as it was`.
6. `last_check` is updated with the time and the uncovered targets.

Shadow mode logs `would_block` and passes, as for every Stop item. The loop guard is unchanged: once per turn chain (`own_block_in_chain`), re-checked at the end of every later turn. Reverting the change clears the item at the next Stop (the state equals the baseline again).

`stop_repair_reachability`: the new problem prefix maps to the repair above in `REPAIRS`, and a CLI sequence (add an entry covering the target, then Stop) is proven to pass.

### 20.7 #1: the SessionStart line

`_denial_items` now reads the session's fingerprint record. For a denial row whose targets were all really compared by the session's last Stop check (`last_check.compared`: a watched file that was snapshotted, or a watched program target whose source was available at the baseline and at that check; review W5 M4), and whose session ran that check after the denial:
- none of its targets is in `last_check.uncovered`: the line is dropped (the actual-change check found no unledgered change);
- some are: the line becomes `denied <targets> in <key> <age> ago — CHANGED with no ledger entry (actual-change check <age> ago)`.

Any other denial keeps the existing line, because #1 cannot see its target (a remote host, a `cmd:` target, an HTTP call).

### 20.8 Residual risk after Revision 6

- Changes made before the session's first HIGH-class point are not seen: the baseline is taken there (the operator's ruling). A session that never reaches a HIGH-class point has no record and no Stop cost.
- Remote hosts, HTTP and MCP targets, keychain items and accounts are not fingerprinted.
- `pfctl` rules need root and are not read; `/etc/pf.conf` and `/etc/pf.anchors/` are. Linux `iptables` and `nft` live rules need root and are not read; their files are.
- Permission-rule changes in `~/.claude/settings*.json` are ignored on purpose (§20.4).
- Another session's change to a protected target (a test stack's container, a shared launchd job) blocks this session's Stop once per turn chain. The repair is a ledger entry with `--none-reason` naming the other session. Docker one-shot containers (restart policy `no`) are excluded to keep this rare.
- A replaced probe binary can hide a change (§20.3).
- Watched file targets are lower-cased, as classifier targets are, and are read through the case-insensitive default of APFS. The check is unsupported on a case-sensitive volume (Linux ext4, case-sensitive APFS); there the actual-change check would see no change to a watched path with upper-case letters, because the path reads as absent at both points. It does not fail closed there. Post-release backlog item W5-B (case-insensitive resolution, one path component at a time) must land before any BPS image or Linux host enables the W5 gate (CI finding on run 45044875578 attempt 3, 2026-11-22).
- Not yet measured on the operator's workstation (review W5 LOW 9, 10): third-party app helpers that appear in `launchctl list` only while their app runs would read as `loaded → absent` when the app quits; a Docker Desktop Resource Saver wake-up longer than the probe deadline reads as `docker:local:unavailable`. Each blocks Stop once per turn chain; measure them before the live install and add the labels to the skip list if needed.
- Cost: the baseline takes about 0.5 s once per session (measured on the operator's workstation: `launchctl list` 5 ms, `print-disabled` 7 ms, `crontab -l` 6 ms, `docker ps` plus `inspect` 0.4 s with 88 containers); each Stop with a record pays the same.

### 20.9 Install

The installer and `change-impact-ctl.sh` gain `change_impact_fingerprint.py` and `change_impact_probe.py` in `MANIFEST` and `GATE_FILES`, with their sha256 pins (`scripts/repin-installers.py`). Installing this revision on a hardened host is an operator step under sudo (§11.1); no build or review step installs it.

### 20.10 Builder tasks (TDD order)

- **W5-T1** (#6): the §20.2 tests first (red), then the families, labels, hints and keywords; then the bypass matrix and the mutants. `tests/run_all.sh` green.
- **W5-T2** (L-2X): `test_probe_static.py` first, then `change_impact_probe.py`, with stub binaries under `tests/fixtures/probe-bin/` used through `CHANGE_IMPACT_TEST_PROBE_DIR`.
- **W5-T3** (#1 record): `test_fingerprint.py` first: every §20.4 class, the change rules (each direction, positive and negative), acknowledged state, unavailable sources, truncation, the 0600/0700 modes and TAMPER on the record path.
- **W5-T4** (#1 gate): `test_gate_pre.py` and `test_gate_stop.py` cases first: baseline at the first HIGH point and not at a BROAD one; watched targets; an obfuscated change (`L=launch; ${L}ctl bootout …` simulated by changing the stub state) blocks Stop; a covered change passes and is acknowledged; a closed covering entry passes; an abandoned one blocks; a reverted change passes; shadow mode passes; the loop guard; both fast paths. Then the SessionStart cases of §20.7.
- **W5-T5**: installer and ctl lists, pins, `docs/verification.md`, the mutation-vacuity run (`run_all.sh --mutation`) with the new mutants (M-W5-1a: the Stop check skipped; M-W5-1b: coverage always true; M-W5-1c: closed entries not counted; M-W5-1d: the acknowledged state ignored; M-W5-1e: the baseline taken at BROAD too; M-W5-1f: the permissions key kept).
