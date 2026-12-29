# Configuration — bulletproof-governance-plugin

Everything here is optional: with no configuration the plugin runs its conservative
default (two gates, four guards and the audit-step hook, see [INSTALL.md](INSTALL.md)) against neutral built-in
defaults. A template of every environment variable is in
[`config/governance.env.example`](../config/governance.env.example) (placeholders only).

Two kinds of configuration exist, on purpose:

- **Environment variables** — for the plugin hooks and services, which run with your
  session environment.
- **Files beside the code** — for anything a *gate* reads. In hardened mode
  ([HARDENED-MODE.md](HARDENED-MODE.md)) gates run under `env -i` from a root-owned
  directory, so an environment variable could not reach them, and a config file a
  session could edit would let the session switch the gate off. Gate config therefore
  lives next to the gate and is installed with the same ownership as the code.
  Operator files are gitignored (`change_impact/estate.json`, `guards/stop-gates.json`,
  `guards/redact-globs.txt`); the repo ships only `*.example*` versions.

## Where governance keeps its data

Claude Code installs each plugin version into its own directory, so nothing the plugin
writes may live there. Since 0.3.0 everything governance writes goes to one per-user
**data directory**, resolved in this order (first match wins):

1. `GOVERNANCE_DATA_DIR`, if set.
2. `CLAUDE_PLUGIN_DATA`: the persistent directory Claude Code gives the plugin's hooks,
   `~/.claude/plugins/data/governance-<marketplace>/`, kept across updates. Claude Code
   deletes it when you uninstall the plugin from its last scope; `claude plugin uninstall
   --keep-data` keeps it. Export the audit trail first if you need it after an uninstall,
   or set `GOVERNANCE_DATA_DIR` (1.) to a directory outside `~/.claude/plugins/data/`.
3. The same `plugins/data/governance-<marketplace>/` path, worked out from the plugin's
   cache location, when a command or script runs without that variable (for example
   `scripts/run-hitl-api.sh`).
4. `${CLAUDE_CONFIG_DIR:-~/.claude}/governance/` (a git checkout, `--plugin-dir`).

The bash wrappers (`hooks/lib/data-dir.sh`) and the Python side
(`governance/lib/paths.py`) use the same order; `tests/test_data_dir.py` checks that
they agree. `python -m governance.lib.paths` prints the directory in use.

| Path in the data directory | Contents |
|---|---|
| `audit.db` (+ `-wal`, `-shm`) | Audit trail. `GOVERNANCE_AUDIT_DB` overrides this one file. |
| `audit-buffer.json`, `active-manifests.json`, `session-state.json`, `audit.token` | Runtime state. |
| `tool-tiers.yaml`, `host-allowlist.yaml`, `classification-patterns.yaml`, `security-config.yaml` | Your policy files. Copied once from the plugin's read-only templates in `state/`, then never overwritten, so your edits survive updates. A template that gains settings in a later release does not change your copy; compare it with the new template when you update. |
| `manifests/` | Agent manifests; `unknown.yaml` is seeded from the template. |
| `logs/` | Hook logs (`hook-wrapper.log`, `pre-tool-check-failopen.log`, `security-errors.log`, ...). |
| `migrated/<plugin>-<version>/` | Untouched copies of the state found in older plugin directories, owner-only (0700/0600). An old install outside the cache is archived under its directory name; a second one with the same name gets `<name>-2`, and so on. |
| `.migrated-from-plugin-root.json` | Migration record: sources, audit row counts, errors. |

**Migration from 0.2.x and earlier.** Up to 0.2.0 this state lived inside the plugin
directory (`state/`, `governance/state/`). The first time 0.3.0 runs it copies, once and
under a lock: from the current plugin directory and from the older version directories
Claude Code still keeps beside it (`plugins/cache/<marketplace>/governance/<version>/`,
kept for 14 days after an update). Audit events from every old database are merged into
the new one by their unique `event_id`, so nothing is counted twice; each policy file and
manifest is taken from the newest old copy that has it. `session-state.json` is archived
under `migrated/` but not made live: its session id belongs to the old install. Nothing in the old directories
is changed or deleted; each gets a `state/.migrated-to` note. `GOVERNANCE_LEGACY_ROOTS`
(colon-separated plugin directories) replaces the automatic source list. To import an old
install later, for example a hand-installed copy elsewhere on disk, run
`python -m governance.lib.paths --migrate-from /path/to/old/governance`; repeating it is safe.
Run it with no Claude Code session open on the old install: it copies a live database and
then its `-wal` file without a lock, so a session writing to the old install meanwhile can
leave the copy without its last writes.
A source is known by its resolved path, so a relative, absolute or symlinked spelling of
the same directory reuses its own `migrated/` folder.

## Environment variables

| Variable | Used by | Purpose | Default |
|---|---|---|---|
| `GOVERNANCE_POLICY_DIR` | policy loader, hook wrappers, hooks | Root-owned policy directory. Set only through a root-owned source (managed settings). See "Root-owned policy directory" below. | unset (the plugin-only tier) |
| `GOVERNANCE_DATA_DIR` | everything that writes state | Data directory (see above). | `CLAUDE_PLUGIN_DATA`, else `${CLAUDE_CONFIG_DIR:-~/.claude}/governance` |
| `GOVERNANCE_AUDIT_DB` | audit bus, HITL API | Audit database file. | `<data dir>/audit.db` |
| `GOVERNANCE_LEGACY_ROOTS` | first-run migration | Colon-separated old plugin directories to migrate from; empty = none. | automatic (current plugin dir + its sibling versions) |
| `GOVERNANCE_DEBUG` | hook wrappers | `1` = print the informational notes (no Qdrant key, no venv) on every call instead of once per session. | unset |
| `GOVERNANCE_PYTHON` | hook wrappers | Interpreter for the hook wrappers; needs `requirements.txt` installed. The approval gate does not read it (see "Approval gate and the approver"). | the wrappers use the first of `GOVERNANCE_PYTHON`, `/usr/local/governance-venv/bin/python3`, the `python3` on `PATH` and `/usr/bin/python3` that is a usable Python 3.9+ |
| `GOVERNANCE_WRAPPER_TRACE` | hook wrappers | Non-empty = append one line per call to `<data dir>/logs/hook-invocations.log` (also on when that dir holds `.trace-invocations`). | unset |
| `CLAUDE_AGENT_ID` | `pre_tool_check.py` and the other hooks | Agent id the manifest is resolved for. | `unknown` |
| `CLAUDE_DATA_CLASSIFICATION_GATE` | `hooks/approval_gate_hook.py` | `1`/`true`/`yes` = also run the third-party-data hard stop on outbound sends. Read from the hook's environment, so it must be in the environment Claude Code starts with and applies to the whole session; a skill cannot set it per skill. | unset (hard stop off) |
| `GOVERNANCE_RESPONSIBLE_PERSON` | `hooks/post_tool_metrics.py` (not armed by default) | Responsible person recorded in audit attribution. | the human user id |
| `GOVERNANCE_SECRETS_HELPER` | `hooks/pre_tool_*_wrapper.sh` | Bash file defining `vault_export_secrets NAME...`, sourced to resolve `QDRANT_API_KEY` when it is not already exported. Missing helper = hooks run without Qdrant (noted once per session on stderr and in `<data dir>/logs/hook-wrapper.log`). | `~/.claude/scripts/vault-env.sh` |
| `QDRANT_API_KEY` | security modules, `scripts/create_security_collections.py` | Qdrant credential. qdrant-client sends it as the `api-key` request header, never in the URL, and no message in this repo logs it. Over a plain `http://` URL the header crosses the network (and any `HTTP_PROXY`) in clear, so use `https://` for a Qdrant that is not on this machine. | unset (security modules degrade) |
| `QDRANT_URL` | security modules, `scripts/create_security_collections.py` | Qdrant URL. qdrant-client with a URL speaks REST, so point it at Qdrant's REST port. A URL that holds `user:password@` is refused (qdrant-client would drop the userinfo and connect without it): the security modules report Qdrant unavailable and the script exits 1, naming the URL without the password. Put the credential in `QDRANT_API_KEY`. | `http://localhost:6333` (until 0.3.3 the default was 6334, Qdrant's gRPC port; a `state/security-config.yaml` copied by an older version keeps `qdrant_url` at 6334 until you edit it) |
| `SECURITY_CONFIG_PATH` | `security_config.py` | The security-config YAML. | `<data dir>/security-config.yaml` |
| `GOVERNANCE_PLUGIN_DIR` | `scripts/verify-governance-venv.sh` | The plugin checkout to check. | the checkout the script ships in |
| `MEMORY_ANOMALY_THRESHOLD`, `INJECTION_SIMILARITY_THRESHOLD`, `OLLAMA_URL`, `OLLAMA_MODEL` | `security_config.py` | Override the YAML values of the same names. An Ollama URL that holds `user:password@` is refused: nothing is sent, and the embedding is skipped with a warning that names the URL without the password. | the YAML (4.5, 0.85, `http://localhost:11434`, `nomic-embed-text`) |
| `GUARDIAN_AUTONOMY_LEVEL` | `security_config.py` | Guardian autonomy level. | `SEMI_AUTONOMOUS` |
| `FORENSIC_RETENTION_DAYS` | `qdrant_client.py` | Retention date stamped on forensic events. Nothing purges them. | `90` |
| `IDENTITY_TOKEN_TTL_SECONDS`, `IDENTITY_ROTATION_INTERVAL` | `identity_lifecycle.py` | Ephemeral credential lifetime and rotation interval, in seconds. | `86400`, `3600` |
| `SECURITY_JWT_SECRET`, `SECURITY_DASHBOARD_PORT` | `dashboard_api.py` (optional) | Dashboard JWT secret and port. | unset (no secret), `8101` |
| `SECURITY_DASHBOARD_ALLOW_NONLOOPBACK` | `dashboard_api.py` (optional) | `run_dashboard()` binds `127.0.0.1`. A caller that passes another `host` is refused (exit 2) unless this is `1`; the API is plain HTTP, so put TLS in front of it before exposing it. | unset |
| `SECURITY_DASHBOARD_CORS_ORIGINS` | `dashboard_api.py` (optional) | Comma-separated browser origins allowed to call the API cross-origin. `*` is ignored. | unset (no cross-origin access) |
| `GOVERNANCE_HUMAN_GATE_MODE` | `hooks/pre_tool_check.py` | `audit` records a policy-engine `human_gate` and lets the call proceed (the behaviour before the 2026-11-10 review fixes). Anything else blocks the call. | unset (block) |
| `GOVERNANCE_PLUGIN_ROOT` | slash commands, `guards/telegram_approval.py` | Where to import the plugin code from. Since 0.3.0 it no longer decides where state is written. | slash commands: `${CLAUDE_PLUGIN_ROOT}`; `telegram_approval.py`: `~/.claude/plugins/local/governance` |
| `GOVERNANCE_MANIFESTS_DIR` | `governance/lib/manifest.py` | Static agent manifests. | `<data dir>/manifests` |
| `GOVERNANCE_AUDIT_REQUIRE_TOKEN` | audit bus | Refuse audit records from a process without the key in `<data dir>/audit.token`. Run `scripts/governance-audit init-token` first; without a usable key the hooks' records are refused, except those of low-risk calls until a key is pinned (decisions still apply), `max_delegation_count` is never reached, and the hooks say why on stderr and in `logs/pre-tool-check-failopen.log`. Set-up and limits: [ADMINISTRATOR.md](ADMINISTRATOR.md#audit-bus). | advisory |
| `GOVERNANCE_AUDIT_CONTENT` | `hooks/audit_step.py` | `hash` stores only hashes and lengths of prompts, tool input, tool output, refusal reasons and error messages, no text. Ignored with a root-owned policy directory. | `redacted` |
| `GOVERNANCE_AUDIT_PAYLOAD_MAX` | `hooks/audit_step.py` | Bytes of redacted text kept per step (256 to 1048576). | `16384` |
| `GOVERNANCE_APPROVAL_DIR` | approval gate | Local approval receipts (audit only — never consulted for a decision). | `~/.claude/state/approvals` |
| `GOVERNANCE_APPROVAL_WAIT_S` | approval gate | Seconds the gate waits, after putting an approval request in front of the operator through the out-of-band approver, for that approver to report the approval, so a prompt approval releases the same call instead of deny, approve, retry. Only after a request actually reached the operator; a wait that ends unapproved is the usual deny (it says how long it waited). Whole seconds, capped at 300 so the gate still ends inside the hook's timeout; anything else means 0. It can only delay a send, never approve one. Not used by the `web` approver, which waits on its own (`GOVERNANCE_WEB_*`). | `0` (one check, no wait) |
| `GOVERNANCE_OBSERVED_LOG` | approval gate | Log of outbound calls in the observe tier. | `~/.claude/state/outbound-observed.log` |
| `GOVERNANCE_BOT_TOKEN`, `GOVERNANCE_APPROVER_ID` | `guards/telegram_approval.py` | **Keys in the approver config file, not environment variables.** The bundled out-of-band approver (Telegram) is off until the file holds both. The approver id is the numeric Telegram user id whose button press counts as approval. Values set in the environment are ignored: a project `env` block reaches every hook, so it could otherwise name its own bot and approver. | unset |
| `GOVERNANCE_APPROVAL_BOT_ENV` | `guards/telegram_approval.py` | Path of the user-tier approver config file. Not read when `/usr/local/governance-lib/governance-approval-bot.env` exists. The file must be a regular file (not a symlink), owned by you or root, not writable by group or other (keep it mode 600), in a directory that group and other cannot write; otherwise the gate stays closed. | `~/.claude/state/governance-approval-bot.env` |
| `GOVERNANCE_APPROVER_ENV` | `guards/web_approval.py` | Path of the user-tier config file that can select the `web` approver (see "The `web` approver"). Not read when `/usr/local/governance-lib/governance-approver.env` exists. Same ownership rule as the file above. `GOVERNANCE_APPROVER` and the `GOVERNANCE_WEB_*` names are **keys in that file, not environment variables**. | `~/.claude/state/governance-approver.env` |
| `GOVERNANCE_TG_OFFSET` | `guards/telegram_approval.py` | getUpdates offset file; `<file>.used` beside it records the approvals already used. | `~/.claude/state/governance-tg-offset` |
| `GOVERNANCE_PENDING_DIR` | `guards/telegram_approval.py` | One marker per requested digest (dedupes requests; never authority). | `~/.claude/state/approval-pending` |
| `BPM_ENV_FILE` | `scripts/create_security_collections.py` | Env file holding `QDRANT_API_KEY`. | `~/.bulletproof-memory/.env` |
| `AUDIT_INGEST_ENV_FILE` | `scripts/run-audit-ingest.sh` | Env file with the per-producer ingest HMAC secrets. | `~/.config/bulletproof-governance/audit-ingest.env` |
| `STOP_GATES_CONFIG` | `guards/dead_end_gate.py`, `guards/open_ended_question_gate.py` | Alternate wording file (see below). | `stop-gates.json` beside the gate |
| `DEAD_END_GATE_SKIP_HEADLESS`, `OPEN_ENDED_QUESTION_GATE_SKIP_HEADLESS` | the two Stop gates | `1` = pass through, for unattended/headless runs only. Set per process by the headless launcher, never in settings. | unset |

Every other URL these components read from configuration follows the same rule: the Guardian
webhook (`guardian.notification.webhook_url` in `security-config.yaml`) and the vendored
notifier's `CONDUCTOR_NOTIFY_URL` (`~/.claude/conductor-notify.env`) are refused, with nothing
sent, when they hold `user:password@`; the Guardian logs `Notification failed: … refused` and
the notifier logs `REFUSED`, each naming the URL without the password. A token in a webhook's
path is not userinfo and is sent as configured.

How "holds `user:password@`" is judged, the same in every component above and in the vendored
completion gate (`OLLAMA_URL`). The URL is read twice, and it is refused when either reading
finds userinfo:

- **Raw reading.** The URL is split as urllib and httpx split it:
  - The authority is what follows leading control characters and spaces, the scheme and its
    slashes, up to the first `/`, `?` or `#` of the URL as written.
  - The authority holds userinfo when it contains `@` or a percent-encoded `@` (`%40`,
    `%EF%BC%A0`, `%EF%B9%AB`, in any case). The userinfo runs to the last of them, so a
    password that holds `@` or `:` is all userinfo.
  - An `@` in the path, query or fragment is not userinfo. `https://hooks.example.com/team@x/…`
    and `…/hook?to=ops@example.com` are used as configured and shown in full.
  - Sometimes what is left is not `host[:port]`: a password holding an unencoded `/`, `?` or
    `#` cut the authority short (`http://u:pa/ss@host/`), or it holds a control character or
    a space. urllib drops tab, CR and LF before it splits, so `http:/<TAB>/u:pw@host/` has a
    password for it. When an `@` follows such an authority, the URL is refused too, so it
    fails closed.
- **NFKC reading.** The same split runs on the NFKC form of the URL. There a compatibility
  character becomes the ASCII character it stands for: `／` (U+FF0F) becomes `/`, `＃` becomes
  `#`, `？` becomes `?`, `＠` becomes `@`, `：` becomes `:`, and `℅` (U+2105) becomes `c/o`.
- **Non-ASCII authority.** An authority that holds any non-ASCII character in the URL as
  written is refused, with or without a password. When a character in it becomes `/`, `?`,
  `#`, `@` or `:` under NFKC, urllib raises with the authority in its error message and httpx
  reads it unlike its NFKC form; refusing every non-ASCII authority keeps the rule simple and
  closed. Write an IDN host in punycode (`xn--…`). Non-ASCII text in the path or query passes
  the rule, but the urllib-based clients (the vendored completion gate, the Telegram approver and
  the notifier shim) cannot send it and fail without sending anything; percent-encode such text.
- **What a refused URL shows.** Messages name it without the userinfo. A refused URL that holds
  any non-ASCII character shows only its scheme part (`http://<withheld: …>`), because the two
  readings can cut it in different places.
- **Backslash.** A `\` does not end the authority, as in urllib and httpx. A parser that does
  stop at `\` reads an authority that is the start of this one, so it finds no userinfo that
  this rule misses.
- **Limits:**
  - A double-encoded `%2540` is not a delimiter, because no parser decodes it in the
    authority. `http://u:pa%2540host/` is used, and shown, exactly as written.
  - A password whose unencoded `/`, `?` or `#` follows something that reads as a numeric
    port (`http://u:123/x@host/`) is read as a path, as urllib and httpx read it.
  - Neither limit matters if credentials stay out of URLs: Qdrant's key belongs in
    `QDRANT_API_KEY`.

The vendored completion gate, the embedding clients, Qdrant and the Guardian webhook never
follow a redirect from these URLs: a 3xx answer is a failure, logged without its `Location`.

## Approval gate and the approver

`governance/lib/approval_gates.py` decides whether an outbound tool call may proceed.

The approval files (receipts, the observed log, the bot env file, the Telegram offset and
pending markers, and `approval-request-failures.log`) live under `~/.claude/state` whatever
`CLAUDE_CONFIG_DIR` is set to; the variables above move them one at a time.

- **Which tools** — one definition, `guards/outbound_surface.py`. `TIER_ENFORCE`
  (`PUBLISH`, `MAIL`) is blocked until approved; every other outbound category is
  only logged. Move a category between the tuples to change that.
- **Who approves** — an out-of-band approver module. The gate loads
  `~/.claude/scripts/governance/telegram_approval.py` only when that file and every
  directory above it are root-owned and not group/other-writable (the hardened install),
  otherwise the bundled `guards/telegram_approval.py`. The same rule decides whether
  `outbound_surface.py` and `data_classifier.py` are imported from that directory; a
  copy there that you (and so the session) can write is never imported. Neither is
  selectable by environment variable (a project `env` block could otherwise point the
  gate at an approver that says yes to everything).
- **Where the approver's identity comes from** — a file, never the environment. If
  `/usr/local/governance-lib/governance-approval-bot.env` exists it is the only config
  read, and it must be root-owned (a present but untrusted file closes the gate; it does
  not fall back). Otherwise the user-tier file above is read. The API base is fixed at
  `https://api.telegram.org` (`TELEGRAM_API_BASE` is no longer read). **Limit of the
  user tier:** a file you own is a file the session can rewrite, so on a plugin-only
  install the approver's identity is protected from environment injection and from
  other users, not from the governed session itself. Install the root-owned file to
  close that; see docs/HARDENED-MODE.md.
- **What the approver approves** — a SHA-256 over the tool input as canonical JSON (key
  names, booleans and numbers included) plus the full content of every file the call
  references (`file_path`, `file_paths[]`, `writes[].file_path`), streamed with no size
  cap. The approval message carries a short preview of the payload next to the hash.
  The gate cannot stop a referenced file from being replaced between its read and the
  tool's read.
- **Unconfigured means closed.** With no bot token/approver id the gate denies
  enforced-tier sends and says why. To use the plugin without the approval gate,
  remove its entry from `hooks/hooks.json` and bump the version (see HOW-TO-USE).

### The `web` approver (since 0.3.7)

A second approver backend, `guards/web_approval.py`, for installs where the person who
approves works in a local web page run by **another account** (the Bulletproof home app).
It is off unless a config file selects it.

- **Selecting it** — a file, never the environment. If
  `/usr/local/governance-lib/governance-approver.env` exists it is the only file read and
  it must be root-owned; otherwise `~/.claude/state/governance-approver.env`
  (`GOVERNANCE_APPROVER_ENV` moves it), under the same ownership rule as the Telegram
  config. No file: the backend is off and the gate behaves as before. A file that exists
  but is refused, or holds a bad value, closes the gate (it is read before Telegram is
  asked, so not even a Telegram approval passes).

  | Key | Meaning | Default |
  |---|---|---|
  | `GOVERNANCE_APPROVER` | `web` turns the backend on; `telegram` or absent leaves it off; any other value closes the gate | off |
  | `GOVERNANCE_WEB_APPROVAL_DIR` | absolute path of the approvals directory. **Required** with `web`; it is never derived from `GOVERNANCE_DATA_DIR` or `CLAUDE_PLUGIN_DATA`, which a project `env` block can set (the Bulletproof stack uses `/data/approvals`) | none: a config without it closes the gate |
  | `GOVERNANCE_WEB_APPROVER_UIDS` | numeric uids, comma-separated: the only accounts whose decision files count | any account other than the requester |
  | `GOVERNANCE_WEB_APPROVER_GID` | the approver's numeric group. A request file is group-readable (0640) only when its group is this one | unset: request files are 0600, so name the group the approver reads them through |
  | `GOVERNANCE_WEB_WAIT_SECONDS` | how long the hook waits for a decision, 1 to 480 | 480 |

- **What happens on an enforced outbound call** — the hook writes
  `<approvals>/requests/<id>.json` (`id`, `created`, `tool`, `summary`, `requester`,
  `expires`, plus `requester_uid`, `content_sha256`, `version`; mode 0600, or 0640 when
  the file's group is `GOVERNANCE_WEB_APPROVER_GID`) and polls
  `<approvals>/decisions/<id>.json` until the request expires. A missing or expired
  decision is a deny. Each attempt is a new request with a new id; a decision is never
  reused.
- **The decision file** — JSON with `id`, `decision` (`approve` or `deny`), `by`,
  `decided` and `request_sha256` (the SHA-256 of the request file's bytes as the approver
  read them). It counts only when: `decisions/` is a real directory owned by another
  account that the requesting account cannot write (checked on the open directory, and
  the file is opened relative to it); the file is a regular file with one link, owned by
  another account (one of `GOVERNANCE_WEB_APPROVER_UIDS` when set), not writable by the
  requester and with no permission bit for other accounts (write it 0640); `id` is this
  request's; and `request_sha256` matches the request the hook wrote. "The requester"
  is the hook's uid with every group the account is listed in. Anything else is ignored and recorded, and the wait ends in a
  deny. The hook never creates `decisions/`: the approver's installer does, owned by the
  approver's account.
- **Telegram as a second approver** — when the Telegram approver is configured too, both
  are asked. The first decision wins; at the same check a web deny wins over any
  approval. `<approvals>/requests/<id>.result.json` and `<approvals>/requests/audit.jsonl`
  record what each approver said. They are written by the requesting account: an audit
  trail, not evidence.
- **The hook's time budget** — `hooks/hooks.json` gives the approval hook 600 s (the
  value Claude Code documents as the default for command hooks; no larger value is
  relied on). Claude Code lets a tool call go on when a hook is killed by its timeout,
  so the hook ends its own wait first: at most 480 s per request and at most 540 s after
  the gate started on the call, measured on the monotonic clock, with every Telegram
  check run off the main thread and bounded at 10 s. `tests/test_web_approver.py` pins
  the numbers together.
- **Limits** — POSIX and macOS ACLs are not read: do not grant the requesting account an
  ACL on `decisions/`. On a machine with one account nobody else can write a decision,
  so selecting `web` there denies every enforced send. As everywhere in the default tier,
  a session that can rewrite the plugin's own files can rewrite this check; the workspace
  image of the Bulletproof stack ships them root-owned.

## Change-impact gate: `change_impact/estate.json`

The change-impact classifier names hosts and resolves remote home directories from an
estate catalogue. The built-in default is a **synthetic example estate** (RFC 5737
addresses, `example.com` names, account `alice`) — it is what the test suite runs
against. Put your real catalogue in `estate.json` beside `change_impact_classifier.py`
(copy [`change_impact/estate.example.json`](../change_impact/estate.example.json)):

| Key | Meaning |
|---|---|
| `host_aliases` | address or hostname → short alias used in target ids (`systemd:<alias>:nginx.service`) |
| `linux_fleet` | aliases that are Linux servers (remote homes from `linux_homes`) |
| `alias_default_user` | alias → login user assumed when a command does not name one |
| `linux_homes` | user → home on the Linux fleet |
| `workstation_hosts` | aliases of macOS hosts (example: `workstation-2`); `~` on them resolves through `workstation_homes` |
| `workstation_homes` | user → home on the `workstation_hosts` (example: `alice` → `/Users/alice`, `root` → `/var/root`) |
| `mesh_prefix` | address prefix of your overlay/mesh network; such hosts become `mesh-<ip>` |
| `vault_rel` | notes vault, relative to your home; `carried_forward` ledger entries must cite a note under `<vault>/Projects/` |
| `operator_users` | account names that name no particular target (added to the classifier's generic words) |
| `accept_action_aliases` | extra words the ledger CLI takes for `accepted_by_operator` in `--dep` and `--action` (for example the word your own policy text tells agents to use). Stored as `accepted_by_operator`, and still only with the operator's verbatim quote. Lower-case words only; an entry naming another action or a state (`fix`, `carried_forward`, `planned`, `verified`, `accepted`) is dropped. Default `[]` |
| `cli_wrappers` | command → destructive subcommands. A call of a local command that drives an API (`{"acme-ctl": ["archive", "pause", "delete"]}`) with one of those subcommands is `H-HTTP`, target `tool:<host>:<command>-<subcommand>[-<first operand>]`. The command is matched by basename, with or without one file extension (`acme-ctl`, `/opt/acme/acme-ctl.sh`); the subcommand is its first positional (the second when an option comes first), case-insensitive. Default `{}` |
| `local_api_ports` | loopback ports that serve a real API. HTTP to `localhost`/`127.x`/`0.0.0.0` on these ports is not narrowed to `B-HTTP` as a local dev/test server: a PATCH/DELETE, a status/archive body or an action path (`/archive`, `/pause` …) is `H-HTTP`, and a plain POST is `B-HTTP`, as for a remote host. List 80 or 443 to cover a URL that names no port. Default `[]` |
| `high_risk_files` | paths or globs whose edit, write, move or removal is `H-FILE-OPERATOR` (after the built-in path classes). An absolute pattern matches from `/`, a relative one at any directory boundary (`acme/agents.yaml`); `*` and `?` stay within one directory, `**` crosses them; a trailing `/` covers everything beneath. Applies on every host. Default `[]` |

A malformed or unreadable file keeps the defaults. A key of the wrong type keeps its
default; within `cli_wrappers`, `local_api_ports` and `high_risk_files` an entry of the
wrong shape (a non-string subcommand, a port outside 1–65535, an empty path) is dropped
on its own and the rest apply. With the three extension keys unset nothing changes. When installed root-owned, edit it
with the same procedure as the gate code.

## Guards armed on install

`hooks/hooks.json` arms four guards through `hooks/guard_run.sh`:

| Guard | Event / matcher | Off switch (key in `guards.json`) |
|---|---|---|
| `destructive_action_guard.py` | `PreToolUse` / `""` (every tool; `Monitor` commands are judged like `Bash`) | `"destructive_action_guard": false` |
| `secret_output_guard.py` | `PreToolUse` / `Bash\|Monitor` | `"secret_output_guard": false` |
| `credential_write_guard.py` | `PreToolUse` / `^(Write\|Edit\|MultiEdit\|NotebookEdit\|mcp__.+__memory_store)$` (any memory server's `memory_store`) | `"credential_write_guard": false` |
| `self_kill_guard.py` | `PreToolUse` / `Bash` (a `Bash` matcher also sees `Monitor` commands) | `"self_kill_guard": false` |

The off switches live in ONE JSON file, the first of these that exists:

1. `guards.json` beside the guards (`<plugin>/guards/guards.json`): an administrator's
   file. In hardened mode install it root-owned; when it exists, yours is not read.
2. `~/.claude/governance/guards.json`: yours, where `~` is your account's home directory
   as the password database records it. `$HOME` and `$CLAUDE_CONFIG_DIR` are **not**
   consulted: a project's settings `env` block reaches every hook, so either could point
   the guards at a `guards.json` a repository ships. Not read when `GOVERNANCE_POLICY_DIR`
   is set (a root-owned policy directory).

```json
{"destructive_action_guard": false, "self_kill_guard": false}
```

A key set to `false`, `0`, `"off"`, `"false"`, `"no"` or `"0"` switches that guard off;
anything else, or no key, leaves it on. The change applies to the next tool call; no
restart. The file is ignored, and every guard stays on, when it is a symlink, not a
regular file, owned by anyone but you or root, group- or world-writable (keep it mode 600
or 644), larger than 64 KiB, or not a JSON object; the reason goes to the hook's stderr.

There is deliberately **no environment variable** for these. A settings.json `env` block,
including a project's, reaches every hook, so an environment switch could be flipped by
any repository a session opens. **Limit of the user file:** a file you own is a file the
session can rewrite too, as with the approver's user-tier file above; the
administrator's file (1.) closes that.

**The session may not change the switch file.** The destructive-action guard refuses
any tool call that would change a file named `guards.json`, before it reads its own
switch, so the refusal holds with that guard switched off: `Write`, `Edit`, `MultiEdit`,
`NotebookEdit`, an MCP tool whose path argument names the file, and a `Bash` or `Monitor`
command that names it, unless the command is a plain read (`cat`, `jq`, `grep` and
similar, with no redirection, pipe, chaining or substitution). `Read`, `Grep`, `Glob`
and `LS` are not refused. Only you change the file, by hand, outside the session. The
refusal does not name the file's switches. This is a guard against the obvious ways, not
a sandbox: commands that reach the file without naming it are not noticed. The
administrator's root-owned file (1.) in hardened mode is the real answer.

**The session may not read the audit key.** On the same hook, before any switch or override
is read, `audit_key_guard.py` refuses a tool call that would read, copy or change
`<data dir>/audit.token`, the key of the audit write gate: any tool whose path argument is
that file (also through a link; of an MCP tool every text is judged, whatever its field is
called, but only as one path, and a relative path is refused too when it contains the file's
name or its last part is a pattern that takes it in, such as `data/audit.*`), a `Bash` or
`Monitor` command that names it or reaches it with a glob, a variable or a `cd` in the same
command, one that reads or copies a whole directory the key is in (`grep -r`, `cp -R`,
`tar`, `find -exec`), a `Grep` over such a directory in every output mode and with any file
filter, and `governance-audit init-token`. `ls`, `stat` and a plain `grep` for the name in
other files pass. It also refuses some harmless commands, for example a commit message that
contains the file's name. When a key is there, a call the check cannot judge is refused too:
malformed, or more than 128 working directories. When there is no answer within 2 seconds,
it depends on how far the check got. Not loaded yet: the call passes, also with the setting
on and a key there. Loaded, but the search for the key's files not finished: it is refused
with the setting on and passes with it off, also with a key there. Search finished: it is
refused when there is a key. The destructive-action guard still decides, and its refusal is
the one shown. With the setting off and no key, nothing is refused; with the setting on, the
key's place is protected before there is a key. This too is a guard against the obvious
ways, not a sandbox: a script file, or a name built or encoded at run time, gets past it.
So does a wildcard that matches the name of a link to the key's directory
(`cat curren*/a*n`); the link's name written out does not.
Not judged for an MCP tool: a relative pattern made only of wildcards (`src/*`; a brace that
splits the name, `{audit,x}.{token,md}`, counts as one); and, in a field not named like a
path, a text whose normalised path is longer than 4096 characters, a path inside a longer
text, or a relative one with a space that leads to the key only from a folder of the
server's own. A plain `find` with a name filter that leaves the key out passes, also when an
`-o` lets the key in; one with `!` or `-not` does not. Quoted text that itself looks like a
recursive search (`echo 'rg x'`) is judged as one.

**Which file names the secret-output guard takes for an env file.** The bare name
(`.env`, `app.env`, `.env.local`), every name that begins with `.env` (`.envrc`), and a
name with one of these endings: `rc`, `old`, `bak`, `backup`, `copy`, `orig`, `save`,
`prod`, `production`, `dev`, `development`, `local`, `stage`, `staging`, `test`,
`secret`, `secrets`, `live` or a number (`app.env_old`, `app.env2`), or one the shell
fills in (`app.env_*`). An env file with another ending is shown, for example
`app.env_mycompany`, and so can be a listed one in another spelling. A name in code such as `self.env_name` is left alone; one that
looks like a file, such as `self.env_test`, is still rewritten.

The switches apply to the copies the plugin arms. A guard you register yourself in
`settings.json` (guards/README.md) runs whatever this file says; remove that registration
to stop it.

What else differs on the plugin-armed copies:

- **No session-wide override.** The destructive-action guard's `CLAUDE_CONFIRMED_DESTRUCTIVE`
  environment variable (which let destructive MCP tool calls through for a whole session)
  is ignored, for the reason above. Once you have confirmed such a call, run it yourself,
  or switch the guard off for the moment and back on afterwards. The per-command
  `CONFIRMED_DESTRUCTIVE=1` prefix for shell commands still works on every copy; it counts
  only as a leading assignment of a command (`CONFIRMED_DESTRUCTIVE=1 rm -rf build`), never
  inside a comment, a quoted string or an `echo`, and it confirms only the command it
  leads: in `rm -rf x; CONFIRMED_DESTRUCTIVE=1 true` the `rm` is still stopped.
- **A commit or PR message is not read as a command.** When the whole command only
  writes messages (`git commit|tag|notes`, `gh`/`glab` `pr|issue|release`
  `create|edit|comment|review`, plus `git add`, `git push`, `cd`), with its heredocs as
  `cat <<'EOF'` inside `$( )` or on the writer's own stdin with a quoted delimiter, the
  heredoc bodies and the message-flag values are skipped by the destructive matchers. So
  `git commit -m "$(cat <<'EOF' ... EOF)"` whose message mentions `git push --force` goes
  through. Anything else in the command (another program, a pipe, an unquoted delimiter, a
  `git -c` that runs code) and the text is read as before.
- **No auto-approval.** The guards never answer `allow`: a call they pass goes on through
  Claude Code's own permission flow. The secret-output guard's rewrite (the command piped
  through the redactor) is judged by your permission rules as the command that will run,
  so an allow rule such as `Bash(cat:*)` does not cover it: interactively you get a
  prompt, and in a non-interactive `-p` run without a matching rule it is denied. Allow
  `Bash` more broadly for such runs, or switch the guard off for them.
- **Output streams.** The redactor masks and writes output line by line (a private-key
  block is held until its END line), so a long-running command or a `Monitor` watch that
  touches secret material shows its output as it comes. A key block with no END line
  (`head -3 id_ed25519`, a cut-off stream) is masked from its BEGIN line on.
- **The launcher takes nothing from the environment that picks the code.**
  `hooks/guard_run.sh` takes its Python from a fixed list, runs it with `-I -X utf8`, and
  drops `DEVELOPER_DIR`, `SDKROOT`, `TOOLCHAINS` and the loader variables first (the macOS
  `/usr/bin/python3` stub runs `$DEVELOPER_DIR/usr/bin/xcrun`). Hook input is read as
  UTF-8 whatever the locale. The shell that starts the launcher is not covered; see the
  limits below.

**Limits of the armed guards**, stated plainly. They are pattern-based protection on top of
Claude Code's permission prompts, not a sandbox:

- A project's `.claude/settings.json` can set `"disableAllHooks": true`, which turns off
  every hook, these included. Only managed settings (hardened mode,
  docs/HARDENED-MODE.md) close that.
- The same goes for the environment of the shell Claude Code starts to run a hook
  command: before `bash -p` applies, that outer shell reads `BASH_ENV` (bash),
  `SHELLOPTS`/`PS4` (sh) or `ZDOTDIR` (zsh), so a project `env` block that sets them can
  stop every hook from running, the approval gate included. The plugin cannot harden a
  shell that starts before its own code; pin those variables in managed settings, as for
  `disableAllHooks`.
- Shell commands a skill injects into its own prompt run without `PreToolUse` hooks, so
  no guard sees them.
- A script an interpreter runs (`python3 - <<'PY'`, `node -e`) is read as text: one that
  merely mentions `git push --force` or `DROP TABLE` is stopped like one that runs it.
  Write such a script to a file first, or confirm it.
- A command the secret-output guard rewrites runs in a subshell, so a `cd` or `export`
  inside it does not carry over to the next command.
- A secret split across lines (`fold -w 10 .env`) is not recognised by the redactor.
  Literal values are read from the registered files in your home (found through both
  `$HOME` and the account's passwd home), the `.env` / `.env.local` of the working
  directory, `/secrets` and `redact-globs.txt`; a `.env` in another directory
  (`cd api && cat .env`) is masked only by its key shapes. Add such files to
  `redact-globs.txt`.
- Outside message writing (above), heredoc bodies are read as command text: a
  `cat > notes.md <<'EOF'` whose text mentions `rm -rf` or `DROP TABLE` is stopped. Write
  such files with the Write tool, or confirm.
- Commands the read-only exemption trusts can still run other programs in rare forms
  (`man -P`, `sort --compress-program`, `git fetch --upload-pack`), as in earlier releases.
- The self-kill guard recognises `kill`, `pkill`, `killall`, and `pgrep`/`pidof` output fed
  to `kill`, behind the common wrappers (`sudo`, `env`, `exec`, `timeout`, `nice`,
  `nohup`, `xargs`); a PID computed any other way is not traced.

## Opt-in guards

See [guards/README.md](../guards/README.md) for registering each guard. Their files:

| File (beside the guard) | Guard | Example |
|---|---|---|
| `stop-gates.json` | `dead_end_gate.py`, `open_ended_question_gate.py` — wording only: `operator_name`, `ask_tool`, `dead_end_rule`, `open_ended_rule`, `next_step_options`, `context_hint` | `guards/examples/stop-gates.example.json` |
| `redact-globs.txt` | `redact-secrets.py` — extra files whose values are masked in command output | `guards/examples/redact-globs.example.txt` |
| `~/.claude/ontology/estate.yaml` | `estate_constraint_gate.py` — your estate model (hosts, roles, constraints, probes) | `guards/examples/estate.example.yaml` |
| `guards.json` | the four guards armed on install — off switches (see above) | `guards/examples/guards.example.json` |

## Policy YAMLs (`state/`)

Unchanged from earlier releases — see [ADMINISTRATOR.md](ADMINISTRATOR.md):
`tool-tiers.yaml`, `host-allowlist.yaml` (**replace the examples with your own**),
`classification-patterns.yaml`, `security-config.yaml`. `state/manifests/unknown.yaml`
is the shipped manifest for the top-level session; without it an armed
`pre_tool_check` would deny every tool.

## Root-owned policy directory (`GOVERNANCE_POLICY_DIR`)

The settings `env` block reaches every hook, and the session's own user can usually write
it, so on a plugin-only install the agent can change anything the environment controls.
With `GOVERNANCE_POLICY_DIR` set (even empty), from a root-owned source such as the `env`
block of `/etc/claude-code/managed-settings.json` (it beats the user's value for the same
name):

- **Policy files** come only from that directory: the four YAMLs above and
  `manifests/<agent>.yaml`. The directory, every directory and symlink on the way to it,
  and each file must be owned by root with no group or other write. A refused file gets
  its strict default and is reported at session start and in
  `<data dir>/logs/policy-errors.log`. The installer contract is in the governance
  handoff (`policy-files-interface.md`).
- **A manifest registry entry** (`<data dir>/active-manifests.json`) can only narrow the
  policy manifest.
- **Ignored environment variables**: `SECURITY_CONFIG_PATH`, `GUARDIAN_AUTONOMY_LEVEL`,
  `MEMORY_ANOMALY_THRESHOLD`, `INJECTION_SIMILARITY_THRESHOLD`, `FORENSIC_RETENTION_DAYS`,
  `GOVERNANCE_MANIFESTS_DIR`; in the hooks and wrappers `CLAUDE_PLUGIN_ROOT` (the code is
  the hook's own plugin), `GOVERNANCE_PYTHON` and the `python3` on `PATH`, `PYTHONPATH`
  and the other `PYTHON*` variables (hooks run with `python -I`), `CLAUDE_AGENT_ID`
  (always `unknown`), `GOVERNANCE_HUMAN_GATE_MODE` (a human gate always blocks) and
  `CLAUDE_CONFIRMED_DESTRUCTIVE` (no override for destructive MCP tools).
- **Interpreter**: `/usr/local/governance-venv/bin/python3` only when the interpreter, every
  link to it, the venv, its `lib` and `site-packages` directories and `pyvenv.cfg` pass the
  same root-owned checks; otherwise `/usr/bin/python3`, with a note once per session.
- **The secrets helper** is `<policy dir>/secrets-helper.sh`, sourced only when it passes
  the same checks; `GOVERNANCE_SECRETS_HELPER` is ignored.
- **The wrappers' own commands**: `PATH` is set to `/usr/bin:/bin` before any command
  runs, and `DEVELOPER_DIR`, `SDKROOT`, `TOOLCHAINS` (the macOS `/usr/bin/python3` stub
  honours them) and `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `GCONV_PATH` are unset
  before the hook runs. A dynamic-loader variable already set when `/bin/bash` starts acts
  before the wrapper can: pin those to their image values in managed settings.

Policy mode assumes the installed plugin copy itself (the hooks, `hooks/lib/trust_check.py`
and `governance/`) is root-owned: it is the trust anchor. A plugin copy the session's user
can write (for example a cache under `~/.claude/plugins`) gives none of these guarantees.

Still read from the environment in that mode: the service endpoints (`OLLAMA_URL`,
`OLLAMA_MODEL`, `QDRANT_URL`, `SECURITY_DASHBOARD_PORT`): pin them in managed settings;
`GOVERNANCE_DATA_DIR`, `GOVERNANCE_AUDIT_DB`, `GOVERNANCE_APPROVAL_DIR` and
`CONDUCTOR_STATE_PATH` (their defaults are the session user's to write anyway);
`CLAUDE_DATA_CLASSIFICATION_GATE` and `GOVERNANCE_AUDIT_REQUIRE_TOKEN`;
`GOVERNANCE_APPROVAL_WAIT_S` (it can only delay an outbound send, by at most 300 s).

`hooks/hooks.json` runs every shell wrapper as `/bin/bash -p` in both modes, so `BASH_ENV`,
exported functions and a `bash` found on `PATH` never reach a hook.

## Hardened mode host constants

The optional root-owned layer names the governed account literally. Set it with
`scripts/set-host-constants.py --user <you>`, which also re-pins the installers
(`scripts/repin-installers.py`), then commit the result: the root installer verifies
the committed files. See [HARDENED-MODE.md](HARDENED-MODE.md). The change-impact test
suites read the configured account from the same constants, so they run unchanged on
a tree configured for any account.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
