# Governance Audit Ingest Receiver

The audit-ingest receiver is a host-side HTTP service that accepts HMAC-signed audit event batches from Docker containers (economics-api, runtime-security) and writes them through the single-writer `AuditBus` to `<data dir>/audit.db` (docs/CONFIGURATION.md, "Data directory").

**Location:** `governance/lib/audit_ingest_api.py`  
**Bind:** `127.0.0.1:8127` (loopback only)  
**Launcher:** `launchd` job `com.example.governance-audit-ingest`  
**Log:** `~/Library/Logs/governance-audit-ingest.log`

## Architecture

Containers cannot mount the governance state across the Docker Desktop VM boundary safely. Instead, they POST signed event batches to this receiver running on the host. The receiver:

1. Validates HMAC signatures per key
2. Checks rate limits per key
3. Enforces event-type namespace boundaries
4. Writes valid events through `AuditBus.ingest_external()` in a single transaction
5. Returns per-event results (inserted, duplicate, rejected)

This preserves the single-writer invariant: only governance hooks and this receiver write to `audit.db` (plus the one-time data-dir migration, `governance.lib.paths`).

## Endpoints

### `POST /v1/audit/events`

Ingest a batch of 1..200 signed events.

**Authentication Headers** (per-producer HMAC key):

| Header | Value | Example |
|--------|-------|---------|
| `X-Audit-Key-Id` | `economics-api` or `runtime-security` | `economics-api` |
| `X-Audit-Timestamp` | 10-digit Unix seconds, ±300 s tolerance | `1760000000` |
| `X-Audit-Signature` | `sha256=<hex>` or bare hex HMAC-SHA256 | `sha256=a1b2c3...` |

**HMAC Scheme:**

```
Message = "<timestamp>." + raw_request_body_bytes
Key     = AUDIT_INGEST_HMAC_SECRET_ECONOMICS or AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY (UTF-8)
Digest  = lowercase hex SHA-256
Header  = "sha256=" + digest (optional "sha256=" prefix accepted)
```

**Request Body** (Content-Type: `application/json`):

```json
{
  "events": [
    {
      "event_id": "9b2e4c1a-5d3f-4e8b-a7c6-1f0e2d3c4b5a",
      "timestamp": "2026-10-07T17:12:00.123+00:00",
      "audit_session_id": "6a1f0e2d-3c4b-4a5b-9c8d-7e6f5a4b3c2d",
      "event_type": "economics.cost_event",
      "agent_id": "claude-tracked",
      "tool_name": null,
      "task_id": null,
      "target_agent_id": null,
      "detail": {"model": "claude-sonnet-5", "cost_cents": 1},
      "outcome": "info"
    }
  ]
}
```

**Constraints:**

| Field | Constraint | Error |
|-------|-----------|-------|
| `Content-Length` | Required, matches `^\d{1,7}$` | 411 / 400 |
| Body size | ≤ 524,288 bytes (512 KB) | 413 |
| `events` | List of 1..200 items | 422 |
| Per-event `detail` | JSON object ≤ 16,384 bytes, all field values must encode as UTF-8 | rejected |
| String fields (free-text) | All must encode as UTF-8 (rejects lone surrogates like `\ud800`) | rejected with `invalid_field: <name>` |
| `event_id` | UUID (canonical, unique in DB) | 200 with status `duplicate` |
| `timestamp` | ISO-8601 aware, within `[now - 7 days, now + 300 s]` | per-event `status: "rejected"` with `reason` `stale_event` (older than max age) or `future_timestamp` (>300 s in the future) |
| `event_type` | Must be an `EventType` enum value with correct prefix (`economics.*` or `security.*` per key) | rejected |
| Unknown top-level keys | Any key besides the 10 allowed | rejected with `unknown_field: <names>` |

**Response 200:**

```json
{
  "accepted": 3,
  "inserted": 1,
  "duplicates": 1,
  "rejected": 1,
  "results": [
    {"index": 0, "event_id": "9b2e...", "status": "inserted"},
    {"index": 1, "event_id": "1c3d...", "status": "duplicate"},
    {"index": 2, "event_id": "7f8a...", "status": "rejected", "reason": "stale_event"}
  ]
}
```

**Errors (in order):**

| Code | When | Header | Body |
|------|------|--------|------|
| 404 / 405 | Unknown path / wrong method | — | `{"error": "<message>"}` |
| **503** + `Retry-After: 1` | Inflight limit reached (8 concurrent requests) | `Retry-After: 1` | `{"error": "busy"}` |
| **503** | Key-id known but its key is unusable, or no key is usable at all | — | `{"error": "ingest disabled for this key"}` (known key-id) or `{"error": "ingest disabled"}` |
| **411** | `Content-Length` missing | — | `{"error": "..."}` |
| **400** | `Content-Length` malformed (not `^\d{1,7}$`) | — | `{"error": "..."}` |
| **413** | Body size exceeds 524,288 bytes | — | `{"error": "..."}` |
| **401** | Unknown key-id, bad signature, non-ASCII header, or skew > 300 s | — | `{"error": "unauthorized"}` |
| **429** + `Retry-After: N` | Request rate limit exceeded | `Retry-After: <ceil seconds>` | `{"error": "..."}` |
| **400** | Invalid JSON | — | `{"error": "..."}` |
| **422** | `events` missing, not a list, empty, or > 200 | — | `{"error": "..."}` |
| **429** + `Retry-After: N` | Event count exceeds per-minute bucket | `Retry-After: <ceil seconds>` | `{"error": "..."}` |
| **503** + `Retry-After: 60` | Free disk < 2 GB (env `GOVERNANCE_AUDIT_INGEST_MIN_FREE_BYTES`) | `Retry-After: 60` | `{"error": "low_disk"}` |
| **503** + `Retry-After: 5` | Database error (nothing written) | `Retry-After: 5` | `{"error": "..."}` |
| **500** | Unexpected handler exception (type logged only, not details) | — | `{"error": "internal error"}` (connection closed if response already started) |

**Key-based Namespace Enforcement:**

| Key-Id | Allowed Prefix | Rejects |
|--------|---|---|
| `economics-api` | `economics.*` | Any `event_type` not starting with `economics.` |
| `runtime-security` | `security.*` | Any `event_type` not starting with `security.` |

Unknown key-ids → 401.

### `GET /v1/audit/health`

Unauthenticated health check (loopback only).

**Response 200:**

```json
{
  "status": "ok",
  "service": "governance-audit-ingest",
  "version": "1.0.0",
  "keys_configured": ["economics-api", "runtime-security"],
  "db_ok": true,
  "last_ingest_at": "2026-10-07T17:12:30.456+00:00",
  "started_at": "2026-10-07T14:00:00.000+00:00"
}
```

**Status values:**

- **`ok`**: All configured keys are usable, database is available.
- **`degraded`**: Fewer than 2 keys are usable OR database unavailable. Requests to unusable keys return 503.

**Never includes:** paths, event counts, limits, secrets, digests.

## Rate Limits

Per-producer tokens with automatic refill and per-request charging:

| Limit | Default | Env Variable | Applies To |
|-------|---------|---|---|
| Request bucket | 20 capacity, 10 refill/sec | `GOVERNANCE_AUDIT_INGEST_RPS`, `_BURST` | Request count |
| Event bucket | 5,000 capacity, 5,000 refill/min | `GOVERNANCE_AUDIT_INGEST_EVENTS_PER_MIN` | Total events in request |
| Inflight (concurrent) | 8 | `GOVERNANCE_AUDIT_INGEST_MAX_INFLIGHT` | Active handler threads |

When exhausted:
- Request bucket → 429 + `Retry-After: <ceil seconds until refill>`
- Event bucket → 429 + `Retry-After: <ceil seconds until refill>`
- Inflight → 503 + `Retry-After: 1`

**Charging:** Only after authentication succeeds, so unauthenticated clients cannot drain a key.

## Event Age Window

**Default:** 7 days (604800 seconds, env `GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC`)

Events with `timestamp` older than `now - MAX_AGE_SEC` are rejected per-event as:
```json
{"status": "rejected", "reason": "stale_event"}
```

Events not more than 300 seconds in the future are accepted.

**Rationale:** Covers a long weekend plus receiver outage; bounds how far back bulk ingest can reach (producer backoff + compliance-jobs Merkle window).

## Key Configuration (C-5 Hardening)

Keys are read at startup and each time `configure()` is called (test hook).

**A key is UNUSABLE when:**

1. **Unset** — environment variable not set
2. **Too short** — < 32 characters
3. **Duplicate** — SHA-256 digest equals the other ingest secret
4. **Equals backfill key** — SHA-256 digest equals `METRICS_BACKFILL_HMAC_SECRET_SHA256`
5. **Digest missing** — `METRICS_BACKFILL_HMAC_SECRET_SHA256` is absent or malformed (fail-closed: BOTH keys become unusable)

**Plaintext handling:**

If `METRICS_BACKFILL_HMAC_SECRET` (the backfill secret plaintext) is found in the environment, it is immediately deleted and never read. Log message:

```
METRICS_BACKFILL_HMAC_SECRET present in receiver environment; ignored and removed
```

Only the digest (`METRICS_BACKFILL_HMAC_SECRET_SHA256`) is used, preserving per-endpoint secret isolation.

**Startup logging:**

Written to `~/Library/Logs/governance-audit-ingest.log` with the format `%(asctime)s %(levelname)s %(name)s %(message)s`, for example:

```
2026-10-07 21:08:12,345 WARNING governance.audit_ingest ingest key economics-api unusable: too_short
2026-10-07 21:08:12,346 WARNING governance.audit_ingest ingest key runtime-security unusable: backfill_digest_missing
```

Health endpoint always returns 200. The `status` field is `degraded` if fewer than 2 keys are usable or the database is unavailable (otherwise `ok`).

## Configuration

Most variables are read from environment at startup. `GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC` is read per-event:

| Variable | Default | Cast | Purpose |
|----------|---------|------|---------|
| `GOVERNANCE_AUDIT_INGEST_HOST` | `127.0.0.1` | str | Bind address (loopback only) |
| `GOVERNANCE_AUDIT_INGEST_PORT` | `8127` | int | Bind port |
| `GOVERNANCE_AUDIT_INGEST_RPS` | `10.0` | float | Request rate limit (per-key) |
| `GOVERNANCE_AUDIT_INGEST_BURST` | `20` | int | Request burst capacity |
| `GOVERNANCE_AUDIT_INGEST_EVENTS_PER_MIN` | `5000` | int | Event rate limit (per-key) |
| `GOVERNANCE_AUDIT_INGEST_MAX_INFLIGHT` | `8` | int | Concurrent handler limit |
| `GOVERNANCE_AUDIT_INGEST_MIN_FREE_BYTES` | `2147483648` | int | Free disk floor (2 GB) |
| `GOVERNANCE_AUDIT_INGEST_MAX_AGE_SEC` | `604800` | int | Event age window (7 days) |
| `GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK` | (unset) | str | Set to `"1"` to bind non-loopback |
| `AUDIT_INGEST_HMAC_SECRET_ECONOMICS` | (unset) | str | economics-api ingest key |
| `AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY` | (unset) | str | runtime-security ingest key |
| `METRICS_BACKFILL_HMAC_SECRET_SHA256` | (unset) | str | SHA-256 hex of backfill secret (no plaintext) |

Invalid or out-of-range limit values log a warning and fall back to the default without clamping.

## Launcher and Secrets

### Script: `scripts/run-audit-ingest.sh`

Exports ingest secrets and digest before launching:

The env file (`AUDIT_INGEST_ENV_FILE`, default `$HOME/.config/bulletproof-governance/audit-ingest.env`) is never sourced. `read_key()` extracts single keys with `awk -F=`:

```bash
# per key, from the env file (unset when empty)
export AUDIT_INGEST_HMAC_SECRET_ECONOMICS="$(read_key AUDIT_INGEST_HMAC_SECRET_ECONOMICS)"
export AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY="$(read_key AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY)"
# backfill digest only; inherited values are unset first, the plaintext is never exported
METRICS_BACKFILL_HMAC_SECRET_SHA256="$(printf '%s' "$(read_key METRICS_BACKFILL_HMAC_SECRET)" | shasum -a 256 | awk '{print $1}')"

exec "$PY" -m governance.lib.audit_ingest_api   # PY = ./.venv/bin/python, else ./venv/bin/python
```

Fails with exit code 78 if neither venv exists.

**Dry-run mode** (`AUDIT_INGEST_DRY_RUN=1`):

```bash
./scripts/run-audit-ingest.sh  # prints "present: NAME" or "missing: NAME" for each variable, exits 0
```

### Launchd Job: `com.example.governance-audit-ingest`

Example: `launchd/com.example.governance-audit-ingest.plist`. Copy it to `~/Library/LaunchAgents/`, replace the `com.example` label prefix and `/path/to/governance-plugin`, then `launchctl bootstrap gui/$(id -u) <plist>`.

- **Label:** `com.example.governance-audit-ingest`
- **ProgramArguments:** `/bin/bash /path/to/governance-plugin/scripts/run-audit-ingest.sh`
- **StandardOut:** `/tmp/governance-audit-ingest.stdout.log`
- **StandardError:** `/tmp/governance-audit-ingest.stderr.log`
- **KeepAlive:** `{SuccessfulExit: false, Crashed: true}` (restarts on crash or non-success exit)
- **ThrottleInterval:** `15` seconds (minimum delay between restarts)

On failure or exit 78 (missing venv), launchd retries every 15 seconds. On exit 1 or 2 (bind failure or invalid config), same retry policy.

## Health Monitoring

Check the receiver is running and listening:

```bash
curl -s http://127.0.0.1:8127/v1/audit/health | jq .
```

Expected on startup (no events yet):

```json
{
  "status": "ok",
  "service": "governance-audit-ingest",
  "version": "1.0.0",
  "keys_configured": ["economics-api", "runtime-security"],
  "db_ok": true,
  "last_ingest_at": null,
  "started_at": "2026-10-07T17:30:00.000+00:00"
}
```

**Degraded status indicators:**

```bash
# Fewer than 2 usable keys
curl -s http://127.0.0.1:8127/v1/audit/health | jq '.status'
# "degraded"

# No response or connection refused → launchd job not running
launchctl list | grep governance-audit-ingest

# Check logs
tail -f ~/Library/Logs/governance-audit-ingest.log
```

## Container Integration

Containers reach the receiver via Docker Desktop's host forwarding:

```bash
# Inside container, this resolves to host loopback
curl http://host.docker.internal:8127/v1/audit/health
```

Producers use environment variables for configuration:

```yaml
# docker-compose.yml
economics-api:
  environment:
    GOVERNANCE_AUDIT_INGEST_URL: "http://host.docker.internal:8127/v1/audit/events"
    GOVERNANCE_AUDIT_INGEST_KEY_ID: "economics-api"
    GOVERNANCE_AUDIT_INGEST_HMAC_SECRET: "${AUDIT_INGEST_HMAC_SECRET_ECONOMICS:-}"
```

If the receiver is unreachable, producers queue events to a local spool and retry with backoff (economics-api: 15 s doubling to 300 s; runtime-security: 10 s doubling to 300 s). Status is exposed in container health endpoints.

## Operational Commands

### Start/Stop

```bash
# Start the job
launchctl start com.example.governance-audit-ingest

# Stop the job
launchctl stop com.example.governance-audit-ingest

# Restart
launchctl stop com.example.governance-audit-ingest
launchctl start com.example.governance-audit-ingest
```

### Verify Configuration

```bash
# Dry-run exports secrets from .env and prints status
AUDIT_INGEST_DRY_RUN=1 scripts/run-audit-ingest.sh

# Sample output:
# present: AUDIT_INGEST_HMAC_SECRET_ECONOMICS
# present: AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY
# present: METRICS_BACKFILL_HMAC_SECRET_SHA256
# plaintext-backfill-in-env: no
```

### Check Health

```bash
curl -v http://127.0.0.1:8127/v1/audit/health

# Should return 200 with "status":"ok" or "status":"degraded"
```

### Test Event Ingestion

```bash
ts=$(date +%s)
ts_iso=$(date -u +%Y-%m-%dT%H:%M:%SZ)
key_id="economics-api"
event_id=$(uuidgen | tr '[:upper:]' '[:lower:]')
body="{\"events\":[{\"event_id\":\"$event_id\",\"timestamp\":\"$ts_iso\",\"audit_session_id\":\"test-session\",\"event_type\":\"economics.cost_event\",\"agent_id\":\"test-agent\",\"outcome\":\"info\",\"detail\":{}}]}"

sig=$(printf '%s' "$ts.$body" | openssl dgst -sha256 -hmac "$AUDIT_INGEST_HMAC_SECRET_ECONOMICS" -hex | cut -d' ' -f2)

curl -i -X POST http://127.0.0.1:8127/v1/audit/events \
  -H "Content-Type: application/json" \
  -H "X-Audit-Key-Id: $key_id" \
  -H "X-Audit-Timestamp: $ts" \
  -H "X-Audit-Signature: $sig" \
  -d "$body"
```

**Note:** The receiver has a 10-second socket timeout on request bodies. Stalled or truncated uploads are dropped without a response.

## Troubleshooting

**Receiver won't start (launchctl shows error):**

```bash
launchctl list com.example.governance-audit-ingest  # check PID
# Exit status 78 = no venv at ./.venv or ./venv
# Exit status 1 = bind failed (port in use?)
# Exit status 2 = invalid host/port config

tail ~/Library/Logs/governance-audit-ingest.log
```

**Health endpoint shows degraded:**

```bash
curl http://127.0.0.1:8127/v1/audit/health
# status: degraded means < 2 keys usable

# Check logs for key validity errors
tail ~/Library/Logs/governance-audit-ingest.log | grep "ingest key"
```

**Events being rejected:**

Look at the per-event reason in the 200 response (e.g., `stale_event`, `unknown_field`). Check:
- Event timestamp is recent (not > 7 days old)
- Event type matches the key's namespace prefix
- No unknown top-level keys in the event object
- `detail` JSON size ≤ 16 KB

**Rate-limited (429 responses):**

Slow down ingestion or increase bucket sizes via environment variables. Check time to refill:

```
429 Retry-After: 3  # wait 3 seconds before retrying
```

**Containers can't reach receiver:**

Verify:
1. Launchd job is running: `launchctl list | grep governance-audit-ingest`
2. Listening on 127.0.0.1:8127: `lsof -i :8127`
3. Container can resolve host.docker.internal: `docker exec <cid> ping host.docker.internal`
