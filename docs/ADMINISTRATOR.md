# Administrator Guide — bulletproof-governance-plugin

Operational reference for running and tuning the governance plugin: the audit
store, the configuration YAMLs, the HITL observability API, and the
runtime-security backends.

## Runtime state (the data directory)

Since 0.3.0 these files are written to the per-user data directory, outside the plugin,
so updates keep them. Where that is and how state from older versions is migrated:
[CONFIGURATION.md](CONFIGURATION.md#where-governance-keeps-its-data).

| Path (in the data dir) | Contents |
|------|----------|
| `audit.db` (+ `-wal`, `-shm`) | SQLite append-only audit event store (WAL mode). File mode forced to `0600`. |
| `audit-buffer.json` | Buffer fallback for audit events when the DB is momentarily unavailable; replayed on recovery. |
| `active-manifests.json` (+ `.lock`) | Session-scoped manifest registry (TTL 3600 s), file-locked. |
| `session-state.json` | Last `audit_session_id` written by `session_start.py`, conductor manifest hash, and any pending human gate. Hooks take the session from their input's `session_id` and read this id only when the input has none. Not copied by the legacy migration. |
| `manifests/` | Per-agent static manifests; `unknown.yaml` is seeded from the template. Supply your own for your agents. |
| `audit.token` | The audit write gate's key, 64 hex characters (`0600`). Created by `governance-audit init-token`; not there until you run it. |
| `logs/` | Hook logs. |

The configuration files described below ship in the plugin's `state/` as read-only
templates and are copied into the data directory on first run; edit the copies.

## Audit bus

- **Append-only.** Only `INSERT OR IGNORE` — no `UPDATE`/`DELETE` from the
  module. Combined with `0600` file mode this satisfies "inaccessible to NHI
  agents" for the write path.
- **Service-token write gate.** Set `GOVERNANCE_AUDIT_REQUIRE_TOKEN=1` (or
  `true`/`yes`/`on`) to refuse audit records from a process that does not hold the key.
  When unset, enforcement is *advisory* (writes proceed, bypass attempts are logged) and
  the hooks do not read the key.
  - **Set-up.** In your own terminal, with the same `GOVERNANCE_DATA_DIR` and
    `GOVERNANCE_AUDIT_DB` the hooks get, run `scripts/governance-audit init-token`. It
    makes a new key in `<data dir>/audit.token` (mode `0600`) and pins its SHA-256 in the
    audit store. It never prints the key. It names the file and the store it used:
    check that they are the hooks' own (an installed plugin's data directory is
    `CLAUDE_PLUGIN_DATA`, see CONFIGURATION.md). Then turn the setting on. A key file that
    was there but never pinned is replaced: restart a service that holds the old key. Once a
    key is pinned, only `--replace` makes a new one.
  - **Until a key is pinned** the setting refuses what it always refused, the records of
    decisions and steps. The background records of low-risk calls and the replay of
    `audit-buffer.json` still go through without a key, as in earlier versions, so an upgrade
    loses none of them. From the first `init-token` on they need the key too.
  - **What happens then.** Every shipped hook reads the key from that file and compares it
    with the pin. The key is never put in the environment. When the file is missing, is a
    symlink, is not yours, is open to group or others, or does not hold the pinned key, or
    the pin cannot be read, the hook's records are refused and the reason is given; the
    decisions still apply. Each hook process that opens the store says so on stderr and in
    `<data dir>/logs/pre-tool-check-failopen.log` (the approval gate names its own on stderr
    only); `session_start.py`, where you have registered it, shows a warning. Allowed
    delegations are not recorded then either, so `max_delegation_count` is never reached;
    only a limit of 0 still refuses. Events in `audit-buffer.json` wait for a process that
    holds the key. A record refused because the pin cannot be read is lost, not kept in
    `audit-buffer.json`; this can happen while the store or its folder is read-only.
  - **A lost or exposed key.** `init-token --replace` makes and pins a new one; the old one
    stops working. Restart services that were already running. A set-up that fails or is
    killed at its very end can leave a file that does not match the pin: the hooks then say
    so, and `--replace` repairs it.
  - **The session is kept away from the key** by a check in `hooks/guard_run.sh`
    ([CONFIGURATION.md](CONFIGURATION.md#guards-armed-on-install), "The session may not read
    the audit key").
  - **What it does not protect against.** The setting stops records from a process that
    comes without the key. It is not a boundary between processes of the same OS user:
    such a process can read the key file, write to the SQLite file directly, add lines to
    `audit-buffer.json` that a hook replays later, or start without the setting. A hook that
    is already running when the key is replaced can still write its record. The guard
    reads the text of a tool call, so a script file or a name built at run time gets past
    it. It covers the key file, not the store or the folder around it: a tool call can still
    change or replace the store, or copy or unpack something over the folder. A key put there
    does not match the pin, so records are refused and the hooks say so; an emptied store has
    no pin. Once a key exists, the guard refuses a command that names any file called
    `audit.token`, also with the setting off. `governance-audit verify` finds changed or removed rows, not a false row that was
    appended in the regular way. The hooks run as you, so no setting of this plugin closes
    that.
- **A decision does not depend on its record.** When the store is locked, full or cannot
  be opened, a refusal or human gate is still returned. Its record waits in
  `audit-buffer.json` for a later replay, and stderr says so. A record that the buffer
  cannot take either is lost; it is named on stderr and in the log above. The approval gate
  gives its record two seconds; one that this limit loses is named on stderr only.
- **The delegation limit needs a readable store.** Allowed delegations are counted from the
  store and the buffer. When the store exists but cannot be read, the delegation is refused
  with a request to try again; a store that does not exist yet counts as zero.
- **Read access** does not require the token (auditors/dashboards must be able to
  query) but is intended to be further restricted at the OS level by running the
  plugin under a dedicated `gov-audit` user.
- **Event types** are enumerated in `governance/lib/audit_bus.py` (`EventType`),
  including `human_gate`, `human_gate_response`, `policy_deny`, `trust_deny`,
  `delegation_event`, `memory_write`, `circuit_break`, and the `security.*`
  family emitted by the runtime-security modules.

## Configuration YAMLs (tracked, editable)

### `state/tool-tiers.yaml`
Maps tools to `exempt` / `standard` / `elevated` tiers, plus
`elevated_patterns` (fnmatch). Unknown tools default to `elevated`. Edit to add
your own MCP tools or adjust tiers.

### `state/host-allowlist.yaml`
Approved outbound hosts. Calls to hosts *not* listed here can trigger
exfiltration detection in the security layer. **Ships with example entries
(`example.com`, `bulletproofsoftware.ai`, common package registries and public
threat-intel feeds) — replace the examples with your own domains.**

### `state/classification-patterns.yaml`
Regexes that map memory-write content to `internal` / `confidential` /
`restricted` (highest match wins; anything unmatched is `public`). Covers secret
shapes (API keys, private keys, bearer/JWT tokens, cloud access-key IDs), PII
(SSN), CVEs, and internal host/IP patterns.

### `state/security-config.yaml`
Thresholds for the runtime-security layer, read from YAML at start (edit and restart).
Two of the values are loaded but not used by anything: see the note after the list.

- `behavioral_monitor.metrics` — per-metric `min_sessions`, `threshold_sigma`,
  KL-divergence / rate-spike thresholds, and per-`agent_class` overrides
  (`read_only`, `write_authorized`, `external_facing`).
- `guardian` — `autonomy_level` (`ADVISORY` / `SEMI_AUTONOMOUS` /
  `FULLY_AUTONOMOUS`), notification webhook, and configuration-change guards.
- Global thresholds — `memory_anomaly_threshold` (4.5),
  `injection_similarity_threshold` (0.85), `semantic_consistency_threshold`
  (0.35), `forensic_retention_days` (90), plus `ollama_url`, `ollama_model`,
  `qdrant_url` (default `http://localhost:6333`), and `dashboard_port`.

Not used: `forensic_retention_days` and `dashboard_port` are loaded and never read.
Forensic events are stamped with a retention date from the `FORENSIC_RETENTION_DAYS`
environment variable (default 90), but nothing purges them: `forensic_replay.purge_expired`
exists and has no caller. Nothing starts the dashboard on `dashboard_port`.

## HITL observability API

`governance/lib/hitl_api.py` is a **read-only** HTTP surface over the
approval-gate audit trail. It has **no approve/deny endpoint by design** — the
gate has no external control point, so a write-back endpoint would be a fake control.
A policy-engine `human_gate` blocks the tool call and writes the `human_gate` event to
audit.db. There is no in-session approval: the operator changes the agent manifest or
the conductor tier, or runs the tool themselves. `GOVERNANCE_HUMAN_GATE_MODE=audit`
restores the earlier behaviour (record the event, let the call proceed). Governance does
not ask Claude Code for a permission prompt.

Run it:

```bash
GOVERNANCE_HITL_TOKEN=<shared-token> scripts/run-hitl-api.sh
```

Endpoints (all require `Authorization: Bearer $GOVERNANCE_HITL_TOKEN`):

| Endpoint | Returns |
|----------|---------|
| `GET /hitl/health` | `{status, db_path, gate_count, pending_count}` |
| `GET /hitl/gates?limit=N` | Recent gates paired with their response + latency. |
| `GET /hitl/pending` | Gates with no recorded response (unresolved). |

Configuration (env): `GOVERNANCE_HITL_TOKEN` (**required** — fails closed with
401 on every request when unset), `GOVERNANCE_HITL_PORT` (default 8126),
`GOVERNANCE_HITL_HOST` (default `127.0.0.1`; set `0.0.0.0` to expose to a
container — the bearer token is the access control), `GOVERNANCE_AUDIT_DB`
(default `<data dir>/audit.db`). The DB is opened strictly read-only (`mode=ro`).

## Security Qdrant collections

`scripts/create_security_collections.py` provisions the nine collections the
security layer uses (768-dim vectors, cosine distance) against Qdrant
(`QDRANT_URL`, default `http://localhost:6333`), reading `QDRANT_API_KEY` from the
environment or from the env file named by `BPM_ENV_FILE` (default
`~/.bulletproof-memory/.env`):

`agent_behavioral_baselines`, `agent_identity_sessions`, `memory_quarantine`,
`memory_rejected`, `knowledge_anchors`, `injection_signatures`,
`coordination_scores`, `guardian_audit_log`, `forensic_events`.

## Optional security dashboard

`governance/lib/security/dashboard_api.py` is a JWT-authenticated FastAPI service
(its docstring says port 8101; nothing in this repo launches it; `run_dashboard()` binds `127.0.0.1` and refuses another address without `SECURITY_DASHBOARD_ALLOW_NONLOOPBACK=1`; cross-origin browser access is off unless `SECURITY_DASHBOARD_CORS_ORIGINS` lists the origin) exposing sessions, threats, quarantine, Guardian actions,
CSS/TUE scores, identities, forensic replay, and compliance reports. It requires
`fastapi` and `PyJWT`, which are **not** in the core `requirements.txt`; install
them separately if you run the dashboard, with `PyJWT` at 2.14.0 or later
(2.13.0 and earlier carry a CRITICAL authentication-bypass advisory):

```bash
pip install fastapi 'PyJWT>=2.14.0'
```

`requirements-dev.txt` is the hash-locked development/test set; it also pins
these two, but it is not a production install file.

Every token must carry `exp`. `GET /api/security/health` is open; the other GET routes
accept any valid token, and `POST /api/security/token` takes the bootstrap secret, not a
token. The routes that change state or write audit events also require the scope
`guardian.required_scope` in the token's `scope` list: `PUT /api/security/guardian/config`,
`POST /api/security/quarantine/{id}` (promote or reject), and the report routes
`POST /api/security/compliance/soc2` and `POST /api/security/compliance/doi`. With no config
loaded, the quarantine and report routes require `security_admin`, and
`PUT /api/security/guardian/config` answers 500 "Config not loaded". `POST /api/security/token`
issues only `security_dashboard`, so admin tokens are minted outside the API.

## Failure modes

| Hook | On error |
|------|----------|
| `session_start.py` | Never blocks session start. |
| `pre_tool_security.py` | Fail **closed** on unknown errors; fail **open** on missing deps or infra-class errors (DB/network/FS) so a package or backend outage does not brick every tool call. |
| `memory_integrity_hook.py` | Fail **open** on an exception: the error is logged to `memory-integrity-errors.log` and the memory write is allowed. A pipeline verdict (reject or quarantine) and a use-policy rejection block the write. |
| `pre_tool_check.py` | Fail **open** on an exception (logged), so a bug or missing dependency cannot stop every tool call. Verdicts are enforced: `deny` and `human_gate` both block (`GOVERNANCE_HUMAN_GATE_MODE=audit` turns a human gate back into an audited allow). A named agent with no manifest gets the restrictive default (no tools); only the top-level session falls back to `unknown.yaml` in the data directory's `manifests/` (seeded from `state/manifests/unknown.yaml`). |
| `approval_gate_run.sh` (approval gate launcher) | Fail **closed** for outbound tools (`Artifact`, `WebFetch`, `WebSearch`, `mcp__*`) when the gate cannot run or exits non-zero; other tools pass. |
| `guard_run.sh` (the four guards) | Pass, with a note on stderr, when the launcher or a Python 3.9+ is missing. |
| `audit_step_run.sh` | Never blocks: always answers `{}`; a failure goes to stderr and the log. |
| `post_tool_*` / cleanup | Fail **open** / non-blocking. |

## Testing

```bash
python -m pytest tests/
```

The `tests/` modules cover the manifest resolver, trust broker, policy engine, memory
governor, audit bus, HITL API, singletons, integration security, and each
runtime-security module.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
