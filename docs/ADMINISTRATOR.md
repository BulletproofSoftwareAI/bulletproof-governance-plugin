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
| `audit.token` | 64-hex audit service token (`0600`), generated on first init. |
| `logs/` | Hook logs. |

The configuration files described below ship in the plugin's `state/` as read-only
templates and are copied into the data directory on first run; edit the copies.

## Audit bus

- **Append-only.** Only `INSERT OR IGNORE` — no `UPDATE`/`DELETE` from the
  module. Combined with `0600` file mode this satisfies "inaccessible to NHI
  agents" for the write path.
- **Service-token write gate.** Set `GOVERNANCE_AUDIT_REQUIRE_TOKEN=1` (or
  `true`/`yes`/`on`) to enforce that only callers holding the token in
  `<data dir>/audit.token` may write. When unset, enforcement is *advisory* (writes
  proceed, bypass attempts are logged) for backwards compatibility.
  **The shipped hooks do not hold the token yet**, so leave the setting unset when you
  want their records: with it on, most of them are refused. The decisions still apply.
  Each hook process that opens the audit store says that the setting is on, and names each
  decision it could not record, on stderr and in
  `<data dir>/logs/pre-tool-check-failopen.log` (the approval gate names its own on stderr
  only). A warning at session start appears only where you have registered
  `session_start.py`, which is not in the default set (HOW-TO-USE.md).
  Allowed delegations are not recorded either, so with the setting on
  `max_delegation_count` is never reached; only a limit of 0 still refuses.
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
