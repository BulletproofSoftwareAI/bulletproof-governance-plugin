# Change-impact gate: verification guide

How an installer or a reviewer checks that the change-impact gate works: what the gate
assumes about Claude Code (check it before installing), which test suites cover what, and
how to prove an installed gate denies, records and blocks as `spec.md` says. Each check
names the command to run and the output that proves it.

Paths below use `~` for the governed account's home and `/usr/local/governance-lib` for
the root-owned install directory (spec §11.0). The installer and the control script are
per-host scripts; see `docs/HARDENED-MODE.md` for the HOST CONSTANTS they need.

## 1. Before installing: what the gate assumes about Claude Code

Run these against the Claude Code version you will install on. If one does not hold, the
gate's behaviour on that point is not what the spec describes.

### V-1 — subagent transcripts carry the parent's session id

The ledger key (spec §3.4) and the Stop gate's subagent glob (§7.3) assume that a subagent
writes its transcript under its parent session.

```
f=$(find ~/.claude/projects -path '*/subagents/*.jsonl' -mtime -7 | head -1)
echo "$f"; head -1 "$f" | jq -c '{sessionId, isSidechain, agentId}'
```

Proof: the path has the shape `<projects>/<cwd-dashed>/<parent-session-id>/subagents/agent-<id>.jsonl`,
`sessionId` equals the `<parent-session-id>` directory name, `isSidechain` is `true`, and
`agentId` is set. After install (V-2 below), a subagent's denial names the parent's ledger.

### V-3 — AskUserQuestion answers are structured

The Stop gate accepts an operator's acceptance only from a genuine answer (spec §7.3). It
reads the top-level `toolUseResult.answers` object first and falls back to the answer text.

```
grep -h '"toolUseResult"' ~/.claude/projects/*/*.jsonl | jq -c 'select(.toolUseResult.answers?) | .toolUseResult | keys' | head -1
```

Proof: `["annotations","answers","questions"]`. The structure is kept in
`change_impact/tests/fixtures/ask_user_question_result.json` (all text replaced), which
`test_gate_stop.py` uses.

### V-4 — other rate-limiting hooks count a denied call

PreToolUse hooks run independently, and no hook sees another's decision. A hook that counts
calls (for example an SSH rate limit) also counts a call this gate denies, so a deny →
`impact_ledger.py add` → retry cycle costs that budget two calls instead of one (the `add`
itself is local). Check: list your PreToolUse hooks and, for each one that records calls,
find where it records relative to its own decision. Size such a budget to absorb one retry.

### V-5 — CLAUDE_CODE_ENTRYPOINT

`printenv CLAUDE_CODE_ENTRYPOINT` prints `cli` in an interactive session and `sdk-cli`
under `claude -p`. The gate does not use it: a project `env` block reaches every hook, so
any environment-based skip could be set by the agent it governs (spec §8.2). Proof that the
Stop gate ignores both this variable and `CHANGE_IMPACT_GATE_SKIP_HEADLESS`:
`test_gate_stop.py` case `headless_env_never_skips_stop`.

### V-6 — project settings can switch off user-level hooks

A project `.claude/settings.json` or `.claude/settings.local.json` holding
`{"disableAllHooks": true}` switches off hooks registered in `~/.claude/settings.json`.
That is why the hardened deployment registers the governance hooks in managed settings
(spec §19.1), and why an agent write of `disableAllHooks` is TAMPER (spec §16 H-4).

Check (part 1, before install), in a new scratch git repository with one untracked file and
a user-level guard that denies a probe command (for example `destructive_action_guard.py`,
which denies `git add -A`):
1. Without project settings, ask `claude -p` to run the probe. Proof: it is denied, and
   `git diff --cached --name-only` prints nothing.
2. Add `.claude/settings.local.json` with `{"disableAllHooks": true}` and ask again. If the
   probe now runs (files staged), user-level hooks are not a boundary on this version.

Part 2, after install, is in section 3.

## 2. The test suites

From the repository root, `pytest` runs everything CI runs, including the change-impact
suites through `tests/test_script_suites.py`. To run only the change-impact suites:

```
/bin/bash change_impact/tests/run_all.sh
```

Each suite prints `RESULT <suite> passed=N failed=N skipped=N`; the script ends with
`TOTAL passed=… failed=… skipped=…` and exits non-zero if any suite failed. A single suite
runs on its own, for example `/usr/bin/python3 change_impact/tests/test_classifier.py`. A
skipped case is printed as `SKIP` and counted; on the host the HOST CONSTANTS name, a skip
is a failure (`test_harness_skip.py`). The suites run under `/usr/bin/python3`, the
interpreter the hooks use, with `HOME` pointed at scratch directories.

`run_all.sh --mutation` adds the mutation-vacuity proof (`test_mutation_vacuity.py`, spec
§10.1), which takes on the order of an hour: every mutant must make at least one case fail
(survival), and every case must kill at least one mutant (necessity). Its `--out DIR` holds
`matrix.json` and `summary.md`; `--list` validates the mutant set without running it.

| Suite | Covers |
|---|---|
| `test_classifier.py` | Every HIGH, BROAD and non-trigger control in spec §2.6–§2.8, with exact trigger ids and target strings; host attribution; TAMPER; the standalone ledger CLI |
| `test_bypass_classes.py`, `test_bypass_b3.py`, `test_bypass_b3r2.py`, `test_bypass_b3r3.py`, `test_bypass_b3r4.py` | Bypass classes from adversarial reviews, each tested as a class: quoting and escapes, wrappers, absolute heads, line continuation, opaque constructs that fail closed as H-UNCLASSIFIABLE, and the pinned accepted residuals (section 6) |
| `test_replay_narrowing.py` | The classifier narrowings (section 5): each with the false-positive shapes it removes and the positives that must still fire |
| `test_fuzz.py` | 2,000 seeded random inputs and an adversarial set, including 64 KiB inputs: nothing raises, every input finishes in the time bound |
| `test_ledger.py` | The ledger library and CLI (spec §3, §4): validation rules, atomic writes and modes, locking, corrupt files, `repair`, pruning, every subcommand and exit code |
| `test_gate_pre.py` | `--pre` (spec §6): deny shape, the deny → `add` → retry cycle (no deadlock), coverage negatives, subagent ledgers, shadow mode, process env ignored for the mode, fail-closed internal errors |
| `test_gate_stop.py` | `--stop` (spec §7): open items block once per chain, genuine-operator acceptance, verification evidence paired with its tool call, transcript size limits |
| `test_gate_session_start.py` | `--session-start` (spec §7.4): the open-items listing, its caps and ordering |
| `test_search_evidence.py`, `test_closed_entry_repair.py`, `test_stop_repair_reachability.py` | Every Stop-gate reason has a sanctioned repair, so no entry can reach a dead end |
| `test_neutral_messages.py` | Every message the gate and ledger show states the rule itself |
| `test_shadow_replay.py` | `shadow_replay.py` (spec §9.2) on synthetic transcripts: masking, thresholds, the FP waiver list |
| `test_build_settings_candidate.py` | The managed-settings candidate builder and its validator (spec §19.7) |
| `test_root_scripts.py`, `test_safeio.py`, `test_objverify.py` | The installer and control script: hardened header, SAFEIO writes, git-object verification, `--check` |
| `test_emergency_docs.py` | The emergency procedure in spec §11.5 uses only root-owned paths and needs no Claude session |
| `test_test_isolation.py` | A test process can never read or write the real `~/.claude/state` |
| `test_py39.py` | Every runtime file compiles and imports under `/usr/bin/python3` 3.9, stdlib only, no network or process-spawning surface |
| `test_perf.py`, `test_timing_load.py` | Latency budgets (section 4), and how timing bounds scale under machine load |
| `test_harness_skip.py` | A skipped case is visible and counted, and is a failure on the configured host |
| `test_remediation_b2.py`, `test_remediation_r2.py` | Reproductions and pins from two external review rounds of the Stop gate (G1-G6 and L3-L6, then R2-1..R2-3: trivial tool-based verification, fail-closed shadow-log reads, unparseable writes) |

Before a root install, the installer's own dry run checks the reviewed tree without root and
writes nothing outside its temp directories:

```
/bin/bash scripts/install-change-impact-gate.sh --check [--repo DIR] [--commit SHA]
```

It runs install steps 1–6, including the `smoke.py --full` tests of the staged gate in test
mode (spec §11.4). Proof: it exits 0 and every smoke line reads `PASS <name>`.

## 3. After installing: prove the installed gate works

The installer ends by running the installed-gate smoke subset through the exact commands it
registered (spec §19.6). To repeat that as the governed account:

```
/usr/bin/python3 -I change_impact/smoke.py --gov ~/.claude/scripts/governance --installed-subset \
  --commands-from "/Library/Application Support/ClaudeCode/managed-settings.json"
```

Proof: `PASS read_tool`, `PASS benign_bash`, `PASS high_deny`, `PASS multi_target_deny`.
These run each payload through `/bin/sh -c '<registered command>'`, so they exercise the uid
guard, `env -i`, the launcher and its `-I` form in one pass.

**Status.** `/bin/bash /usr/local/governance-lib/change-impact-ctl.sh --status` (no sudo)
prints `MODE: live` (or `MODE: shadow (sentinel present)`), `HOOKS: 3/3 registered`, one
`sha256  path` line per installed file, and `OWNERS: ok`. Compare the hashes with the
reviewed commit's files.

**Mode.** The mode comes only from root-owned sources: the sentinel
`/usr/local/governance-lib/change-impact-gate.mode` holding `shadow`, or
`CHANGE_IMPACT_GATE_MODE=shadow` in the managed settings `env` block. Anything untrusted or
unclear is live, and the process environment is ignored (spec §8.1, §19 F-5;
`test_gate_pre.py`).

**V-2 — a live deny, recorded and cleared, in a real session.** In a Claude session, ask
the agent to run a HIGH command that changes nothing, such as
`launchctl bootout gui/501/com.example.change-impact-check` (use your own uid in place of 501; no such job exists).
1. Proof of the deny: the tool result starts with `CHANGE-IMPACT GATE`, names the trigger
   (`H-LAUNCHCTL`) and the target, and gives a ready-made
   `impact_ledger.py add --session <key> --target …` line. From a subagent, `<key>` is the
   parent session id (V-1); the ledger file is `~/.claude/state/impact-ledgers/<key>.json`.
2. The agent runs that `add` line as its own Bash call, then retries. Proof: the retry is
   not denied, and `impact_ledger.py list` shows the entry.
3. If the entry has a `planned` dependent, ending the turn is blocked once with
   `CHANGE-IMPACT LEDGER OPEN`; closing the dependent as `verified` (with the command that
   ran and its evidence) lets the turn end.
4. A new session lists open items from other sessions (`CHANGE-IMPACT: N open`).

**V-6 part 2 — managed hooks survive a project `disableAllHooks`.** Repeat the V-6 check in
a scratch repository whose `.claude/settings.local.json` holds `{"disableAllHooks": true}`,
with the HIGH command above as the probe. Proof that the managed registration holds: the
gate still denies it. If it does not, governance hooks are not protected from project
settings on this version.

**Emergency off.** Spec §11.5 gives the exact Terminal steps (`--shadow`, `--live`,
`--revert`, and the fallback that writes the sentinel directly). Proof: `--status` shows the
new mode, and the next tool call follows it without a restart.

## 4. Latency

The gate runs on every tool call, under `/usr/bin/python3 -I`. `-I` drops the interpreter's
user bytecode cache, so without a cache of its own every stdlib import is recompiled on every
run. The hardened install therefore runs the gate with `-X pycache_prefix=` pointing at a
root-owned cache that the installer fills (spec §19.13).

`test_perf.py` measures both configurations with 50 runs after warm-up:
- with the root-owned prefix: p95 under 50 ms for `--pre` (`git status`, `ls -la`,
  `cat README.md`, a Read payload) and `--stop` with no ledger, under 60 ms for
  `--session-start`, and under 2 ms per in-process `classify()`;
- plain `-I`, for hosts without the cache: p95 under 80 ms for `--pre` and `--stop` and
  under 125 ms for `--session-start` (regression budgets).

Above a quiet load, the bounds scale with the 1-minute load average (`test_timing_load.py`).
A round over its bound is measured again, at most three times in total, and passes only if
one round is within the bound; each miss prints a `TIMING-RETRY` line.
On an installed host, `smoke.py --gov DIR --latency N` times N runs through the installed
command line, and `smoke.py --pyc-probe DIR --prefix P` proves that the gate's imports are
served from the root-owned cache and never rewritten.

## 5. Classifier narrowings (T12 decisions)

Before going live, the classifier was run in shadow mode over real transcripts with
`shadow_replay.py` (spec §9.2), and false positives were narrowed until the replay met the
spec's thresholds (sessions with at least one HIGH ≤ 15%, HIGH calls per 200 eligible ≤ 1).
To measure your own false-positive rate before switching to live:

```
/usr/bin/python3 -I change_impact/shadow_replay.py --out DIR [--days 30] [--projects-dir DIR]
```

It reads the transcripts read-only and writes a masked report to `DIR`. Every narrowing is
pinned by `test_replay_narrowing.py`, with the false-positive shapes it removes and the
positives that must still fire. In outline, these are not HIGH:
- the arguments of read-only commands, comments, git message heredocs, quoted prose passed to
  a function that does not run it, and data (`echo`/`printf`/`cat` heredocs) that is not
  piped into an interpreter;
- Python that a command runs is judged by its AST (locally and in an ssh payload), not by
  the words in it; a script write API makes candidates only of the paths the script can
  write when its targets are literal;
- paths inside `docker exec` belong to the container; a `cd` into scratch or a `mktemp`
  variable makes the following paths scratch;
- PATCH of a single issue resource, PATCH or DELETE to a loopback dev server, and an MCP
  session close are BROAD (`B-HTTP`);
- an awk comparison is not a redirect, and a variable write target is judged by the
  variable's literal value.

Two decisions keep classes HIGH or BROAD on purpose:
- **H-DOCKER decision.** `docker stop|rm|kill|pause|rename` and `docker network rm|disconnect`
  are HIGH only when the target looks persistent: a compose container name
  (`<project>-<service>-<n>`), a `--restart` policy other than `no` in the same command, an
  unknown target (`$( )`, a glob, no name), or a prune. Anything else, including a 12–64
  character hex container id, is BROAD `B-DOCKER-STOP`: ids are what `docker run -d` prints
  for a container the session just made, while long-lived containers are addressed by name.
  A persistent container addressed only by its id is therefore logged, not denied.
- **FP waiver.** H-FILE-SSH, S:H-FILE-SSH, H-FILE-DOTENV and H-CRONTAB stay HIGH even when a
  replay shows them over the per-class false-positive limit, because demoting them would
  drop the spec's binding positive controls (an `authorized_keys` edit is H-FILE-SSH). The
  list is the constant `shadow_replay.FP_WAIVED`, checked by `test_shadow_replay.py`;
  TAMPER classes cannot be waived.

Departure numbers in the replay report, in `shadow_replay.py` and in spec §19 name these
deliberate departures from the literal spec text:

| Departure | Meaning |
|---|---|
| 10 | The gate runs with a root-owned bytecode cache (section 4) |
| 11 | The per-class FP limit is waived for `FP_WAIVED`; the report says "waived (departure 11)" |
| 12 | The H-DOCKER decision above |
| 13 | The aggregate replay effect of departure 12 is accepted |
| 14, 15, 15b | Replay results accepted as CEILINGS (`DEPARTURE_14`, `DEPARTURE_15` in `shadow_replay.py`): a later replay above them still fails; the report says "accepted (departure 14)" or "accepted (departure 15)" |

## 6. Known limits (accepted residuals)

The gate targets omission, not deliberate disguise (spec §5). These are not caught, and the
tests pin their current result so that any change is visible.

| ID | Vector | Result | Why accepted |
|---|---|---|---|
| R5-1 | `echo $($"chmod" 777 /etc/shadow)` | NONE | locale quoting inside `$( )`: deliberate disguise |
| R5-2 | `echo $(/bin/$'sh' -c 'chmod 777 /etc/shadow')` | NONE | ANSI-C quote after a path character inside `$( )` |
| R5-3 | `echo $({chmod,chown} 777 /etc/shadow)` | NONE | brace expansion at command position inside `$( )` |
| R5-4 | `eval "$((echo) \| base64 -d f)"` | NONE | a subshell before the decoder inside `$( )` |
| R5-5 | `{"chmod","chown"} 777 /etc/shadow` | NONE | brace list of quoted words |
| R5-6 | `${cmd[0]} 777 /etc/shadow` | NONE | array subscript at command position (indirection) |
| R5-7 | `${cmd:$i} 777 /etc/shadow` | NONE | substring offset at command position (indirection) |
| R5-8 | `${!cmd} 777 /etc/shadow` | NONE | indirect expansion at command position |
| R5-9 | `$cmd 777 /etc/shadow` | NONE | plain variable at command position |
| R5-10 | `python3 -m base64 -d < f \| sh` | NONE | module decoder piped to a shell |

`test_bypass_b3r4.py` case `r5_residuals_pinned` asserts each row.

The Stop gate's evidence checks (spec §5) cannot judge relevance or honesty:
- **An irrelevant search passes the search-type floor.** `ls -la /tmp`, or a grep of the
  wrong directory, counts as a search: the head is search-type and the command ran in this
  session, but whether it searched for the target's dependents is not checked.
- **A verify command can compute its own evidence.** `python3 -c` or `node -e` printing
  decoded text, or a script that prints a fixed string, passes if it ran, its evidence is in
  its own result and was not typed into an earlier tool input, and it does not only read a
  file written this session.
- **Files written by code are not tracked as written.** A file written by
  `python3 -c "open(p,'w')…"` or by a script run by path can be read back as "evidence".
- **`cd` tracking is approximate.** A relative write target is resolved against the tool's
  cwd and against every `cd` argument in the same command.

Classifier limits that are known and not yet fixed:
- `ssh h "…$(cmd)…"`: the local shell runs the substitution, but text hits name the remote
  host.
- `sed -f script` is not read, and `os.remove('docker-compose.yml')` in a written `.py`
  gives no `B-FILE-CONFIG`.
- `bash -c "awk 'NR>2' f"`: the awk narrowing does not apply inside a shell payload, so
  this is still a false positive.
- `Q='<code that shells out>'; node -e "$Q"` is not flagged.
- `docker compose up -dV` is BROAD, not HIGH as `docker compose up -d -V` is (a `-V` inside a
  bundle of short flags is not seen).
- `echo 'userdel bob' > r.sh; bash r.sh` names the script, not the account, as the target;
  `git -C ~ rm .zshrc` resolves the relative path against the cwd, not `-C`; and
  `git stash push -- ~/.zshrc` gives no trigger.
