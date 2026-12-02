"""Host audit-ingest receiver: the single host-side write path for container
producers (REQ-OBS-005/006, endpoint contracts E-2 / E-3).

economics-api and runtime-security run in Docker and must not open the
governance audit.db across the VM file share. They POST signed batches to this
receiver on host loopback; it validates them and writes ONLY through
``AuditBus.ingest_external`` (the existing host writer). Security requirements,
labelled inline below: C-3 (limits), C-5 (no ingest key equals the backfill key),
L-1 (constant-time signature compare), L-3 (log categories only), L-5 (no CORS).

Endpoints:
  POST /v1/audit/events   HMAC-signed batch of 1..200 events (E-2)
  GET  /v1/audit/health   unauthenticated status, no paths or secrets (E-3)

Auth (per producer key, D-3 / D-4):
  X-Audit-Key-Id:    economics-api | runtime-security
  X-Audit-Timestamp: 10-digit unix seconds, within +-300 s
  X-Audit-Signature: sha256=<hex HMAC-SHA256(secret, ts + "." + raw_body)>
  Each key may submit only its own namespace (economics.* / security.*).

Secrets (environment, set by scripts/run-audit-ingest.sh):
  AUDIT_INGEST_HMAC_SECRET_ECONOMICS, AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY
  METRICS_BACKFILL_HMAC_SECRET_SHA256  digest only; used for the C-5 check that
                                       no ingest key equals the backfill key.
  The plaintext backfill secret is never read; if present it is removed.

Limits (C-3, env-overridable): GOVERNANCE_AUDIT_INGEST_RPS (10),
  _BURST (20), _EVENTS_PER_MIN (5000), _MAX_INFLIGHT (8),
  _MIN_FREE_BYTES (2147483648); socket timeout 10 s.

Bind: GOVERNANCE_AUDIT_INGEST_HOST (127.0.0.1) / _PORT (8127). A non-loopback
host is refused unless GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK=1.

Logs never contain request bodies, signatures, secrets or digests.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import re
import shutil
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Mapping, MutableMapping, Optional

from governance.lib.audit_bus import (
    AuditAccessDenied,
    AuditStoreUnavailable,
    load_or_generate_service_token,
)

logger = logging.getLogger("governance.audit_ingest")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8127
MAX_BODY = 524288
MAX_EVENTS = 200
MAX_SKEW_SEC = 300
MIN_SECRET_LEN = 32
SERVICE_NAME = "governance-audit-ingest"
SERVICE_VERSION = "1.0.0"

EVENTS_PATH = "/v1/audit/events"
HEALTH_PATH = "/v1/audit/health"

SOURCE_POLICY = {
    "economics-api": {
        "secret_env": "AUDIT_INGEST_HMAC_SECRET_ECONOMICS",
        "prefix": "economics.",
    },
    "runtime-security": {
        "secret_env": "AUDIT_INGEST_HMAC_SECRET_RUNTIME_SECURITY",
        "prefix": "security.",
    },
}
BACKFILL_DIGEST_ENV = "METRICS_BACKFILL_HMAC_SECRET_SHA256"
# Name only. The value under this name is never read (per-endpoint isolation).
_BACKFILL_PLAINTEXT_NAME = "METRICS_BACKFILL_HMAC_SECRET"

_LIMIT_SPECS = {
    # key: (env name, default, cast, minimum)
    "rps": ("GOVERNANCE_AUDIT_INGEST_RPS", 10.0, float, 1e-9),
    "burst": ("GOVERNANCE_AUDIT_INGEST_BURST", 20, int, 1),
    "events_per_min": ("GOVERNANCE_AUDIT_INGEST_EVENTS_PER_MIN", 5000, int, 1),
    "max_inflight": ("GOVERNANCE_AUDIT_INGEST_MAX_INFLIGHT", 8, int, 1),
    "min_free_bytes": ("GOVERNANCE_AUDIT_INGEST_MIN_FREE_BYTES", 2147483648,
                       int, 0),
}

_TS_RE = re.compile(r"[0-9]{10}")
_CL_RE = re.compile(r"[0-9]{1,7}")
_SIG_RE = re.compile(r"(?:sha256=)?([0-9a-fA-F]{64})")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")

_LOG_PATH = Path.home() / "Library" / "Logs" / "governance-audit-ingest.log"

# ---------------------------------------------------------------------------
# Module state. configure() rebuilds everything except the bus and state dir.
# ---------------------------------------------------------------------------
_clock = time.monotonic  # rate-limit clock; tests may freeze it
_WRITE_LOCK = threading.Lock()  # one ingest transaction at a time
_BUCKET_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_LIMITS: dict = {k: spec[1] for k, spec in _LIMIT_SPECS.items()}
_INFLIGHT = threading.BoundedSemaphore(_LIMITS["max_inflight"])
_USABLE_KEYS: dict[str, str] = {}
_UNUSABLE_KEYS: dict[str, str] = {}
_REQUEST_BUCKETS: dict = {}
_EVENT_BUCKETS: dict = {}
_SERVICE_TOKEN: Optional[str] = None
_STARTED_AT: str = datetime.now(timezone.utc).isoformat()
_LAST_INGEST_AT: Optional[str] = None
_BUS = None
_STATE_DIR: Optional[Path] = None


# ---------------------------------------------------------------------------
# HMAC
# ---------------------------------------------------------------------------
def compute_signature(secret: str, ts, body: bytes) -> str:
    """Lowercase hex HMAC-SHA256 over ``ts + "." + body`` (architecture §4)."""
    message = str(ts).encode("ascii") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _verify(body: bytes, ts, sig, secret: str, now: int) -> tuple[bool, str]:
    """Return (ok, reason) with reason in ok|bad_sig|stale_ts. Never raises.

    Comparison is on ASCII bytes with hmac.compare_digest (CISO L-1).
    """
    try:
        if not isinstance(ts, str) or not isinstance(sig, str):
            return False, "bad_sig" if isinstance(ts, str) else "stale_ts"
        if not ts.isascii() or not sig.isascii():
            return False, "bad_sig"
        if not _TS_RE.fullmatch(ts):
            return False, "stale_ts"
        if abs(int(now) - int(ts)) > MAX_SKEW_SEC:
            return False, "stale_ts"
        match = _SIG_RE.fullmatch(sig)
        if not match:
            return False, "bad_sig"
        expected = compute_signature(secret, ts, body).encode("ascii")
        presented = match.group(1).lower().encode("ascii")
        if hmac.compare_digest(expected, presented):
            return True, "ok"
        return False, "bad_sig"
    except Exception:  # noqa: BLE001 - contract: a verifier never raises
        return False, "bad_sig"


# ---------------------------------------------------------------------------
# Keys (C-5)
# ---------------------------------------------------------------------------
def _hex_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def _load_keys(environ: MutableMapping[str, str]
               ) -> tuple[dict[str, str], dict[str, str]]:
    """Return (usable {key_id: secret}, unusable {key_id: reason}).

    A key is unusable when unset, shorter than MIN_SECRET_LEN, equal to the
    other ingest secret (both become unusable), or equal to the metrics
    backfill secret (checked against METRICS_BACKFILL_HMAC_SECRET_SHA256 only).
    A missing or malformed digest fails closed: every key is unusable.
    """
    if _BACKFILL_PLAINTEXT_NAME in environ:
        # Removed without reading: the receiver must never hold this secret.
        del environ[_BACKFILL_PLAINTEXT_NAME]
        logger.warning(
            "METRICS_BACKFILL_HMAC_SECRET present in receiver environment; "
            "ignored and removed")

    unusable: dict[str, str] = {}
    candidates: dict[str, str] = {}
    for key_id, policy in SOURCE_POLICY.items():
        secret = environ.get(policy["secret_env"]) or ""
        if not secret:
            unusable[key_id] = "unset"
        elif len(secret) < MIN_SECRET_LEN:
            unusable[key_id] = "too_short"
        else:
            candidates[key_id] = secret

    digests = {k: hashlib.sha256(v.encode("utf-8")).hexdigest()
               for k, v in candidates.items()}
    ids = sorted(candidates)
    duplicates: set[str] = set()
    for i, first in enumerate(ids):
        for second in ids[i + 1:]:
            if _hex_equal(digests[first], digests[second]):
                duplicates.update((first, second))
    for key_id in duplicates:
        unusable[key_id] = "duplicate_of_other_key"
        candidates.pop(key_id)

    backfill_digest = environ.get(BACKFILL_DIGEST_ENV)
    if not isinstance(backfill_digest, str) or \
            not _DIGEST_RE.fullmatch(backfill_digest):
        for key_id in candidates:
            unusable[key_id] = "backfill_digest_missing"
        candidates = {}
    else:
        for key_id in list(candidates):
            if _hex_equal(digests[key_id], backfill_digest):
                unusable[key_id] = "equals_backfill_secret"
                candidates.pop(key_id)

    for key_id in SOURCE_POLICY:
        if key_id in unusable:
            logger.warning("ingest key %s unusable: %s",
                           key_id, unusable[key_id])
    return candidates, unusable


# ---------------------------------------------------------------------------
# Rate limiting (C-3)
# ---------------------------------------------------------------------------
class TokenBucket:
    """Classic token bucket. Not thread-safe by itself; callers hold
    _BUCKET_LOCK."""

    def __init__(self, capacity: float, refill_per_sec: float):
        self.capacity = float(capacity)
        self.refill_per_sec = float(refill_per_sec)
        self.tokens = self.capacity
        self.updated: Optional[float] = None

    def take(self, n: float, now: float) -> float:
        """Take n tokens. Returns 0.0 when granted, else seconds to wait."""
        if self.updated is None:
            self.updated = now
        elif now > self.updated:
            self.tokens = min(self.capacity, self.tokens
                              + (now - self.updated) * self.refill_per_sec)
            self.updated = now
        if n <= self.tokens:
            self.tokens -= n
            return 0.0
        return (n - self.tokens) / self.refill_per_sec


def _take(buckets: dict, key_id: str, n: float) -> float:
    with _BUCKET_LOCK:
        return buckets[key_id].take(n, _clock())


def _retry_after(wait: float) -> str:
    return str(max(1, math.ceil(wait)))


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def _read_limits(environ: Mapping[str, str]) -> dict:
    limits = {}
    for key, (env_name, default, cast, minimum) in _LIMIT_SPECS.items():
        raw = environ.get(env_name)
        value = default
        if raw is not None:
            try:
                parsed = cast(raw)
                if not math.isfinite(parsed) or parsed < minimum:
                    raise ValueError
                value = parsed
            except (TypeError, ValueError, OverflowError):
                logger.warning("invalid %s, using %s", env_name, default)
        limits[key] = value
    return limits


def configure(environ: MutableMapping[str, str]) -> None:
    """(Re)build limits, keys, buckets and the concurrency semaphore."""
    global _LIMITS, _INFLIGHT, _USABLE_KEYS, _UNUSABLE_KEYS
    global _REQUEST_BUCKETS, _EVENT_BUCKETS, _SERVICE_TOKEN
    global _STARTED_AT, _LAST_INGEST_AT
    limits = _read_limits(environ)
    usable, unusable = _load_keys(environ)
    with _BUCKET_LOCK:
        _LIMITS = limits
        _INFLIGHT = threading.BoundedSemaphore(limits["max_inflight"])
        _USABLE_KEYS = usable
        _UNUSABLE_KEYS = unusable
        _REQUEST_BUCKETS = {k: TokenBucket(limits["burst"], limits["rps"])
                            for k in usable}
        _EVENT_BUCKETS = {k: TokenBucket(limits["events_per_min"],
                                         limits["events_per_min"] / 60.0)
                          for k in usable}
    _SERVICE_TOKEN = _load_service_token()
    _STARTED_AT = datetime.now(timezone.utc).isoformat()
    _LAST_INGEST_AT = None


def set_bus_for_tests(bus) -> None:
    global _BUS
    _BUS = bus


def set_state_dir_for_tests(path: Optional[Path]) -> None:
    global _STATE_DIR
    _STATE_DIR = Path(path) if path is not None else None


def _state_dir() -> Path:
    if _STATE_DIR is not None:
        return _STATE_DIR
    from governance.lib import paths
    return paths.ensure_data_dir()


def _get_bus():
    global _BUS
    if _BUS is None:
        from governance.lib.singletons import get_audit_bus
        _BUS = get_audit_bus()
    return _BUS


def _load_service_token() -> Optional[str]:
    """Read state/audit.token if it exists; never creates it."""
    path = _state_dir() / "audit.token"
    if not path.exists():
        return None
    try:
        return load_or_generate_service_token(path)
    except (OSError, ValueError):
        logger.error("audit service token unreadable or malformed; "
                     "ingest will fail if token enforcement is on")
        return None


def _bind_host(host: Optional[str] = None) -> str:
    host = host or os.environ.get("GOVERNANCE_AUDIT_INGEST_HOST") or DEFAULT_HOST
    if _is_loopback(host):
        return host
    if os.environ.get("GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK") == "1":
        logger.warning("binding non-loopback host %s "
                       "(GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK=1)", host)
        return host
    message = (f"refusing non-loopback bind {host} without "
               "GOVERNANCE_AUDIT_INGEST_ALLOW_NONLOOPBACK=1")
    logger.error(message)
    print(message, file=sys.stderr)
    raise SystemExit(2)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _bind_port(port: Optional[int] = None) -> int:
    if port is not None:
        return port
    raw = os.environ.get("GOVERNANCE_AUDIT_INGEST_PORT")
    if raw is None:
        return DEFAULT_PORT
    if re.fullmatch(r"[0-9]{1,5}", raw) and 0 < int(raw) < 65536:
        return int(raw)
    message = "invalid GOVERNANCE_AUDIT_INGEST_PORT"
    logger.error(message)
    print(message, file=sys.stderr)
    raise SystemExit(2)


# ---------------------------------------------------------------------------
# Health (E-3)
# ---------------------------------------------------------------------------
def _db_ok() -> bool:
    try:
        bus = _get_bus()
        conn = bus._get_connection()
        try:
            conn.execute("SELECT 1 FROM audit_events LIMIT 1").fetchall()
        finally:
            conn.close()
        return True
    except Exception:  # noqa: BLE001 - any failure means the store is not ok
        return False


def health_payload() -> dict:
    keys = sorted(_USABLE_KEYS)
    db_ok = _db_ok()
    degraded = len(keys) < len(SOURCE_POLICY) or not db_ok
    return {
        "status": "degraded" if degraded else "ok",
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "keys_configured": keys,
        "db_ok": db_ok,
        "last_ingest_at": _LAST_INGEST_AT,
        "started_at": _STARTED_AT,
    }


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def _reject_constant(name: str):
    raise ValueError(f"non-finite JSON constant {name}")


class IngestHandler(BaseHTTPRequestHandler):
    server_version = "GovernanceAuditIngest/" + SERVICE_VERSION
    sys_version = ""
    timeout = 10  # request socket timeout (C-3): stalled bodies are dropped

    # -- logging (L-3: categories only, never bodies/signatures/secrets) ----
    def _reset_log(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        self._log = {
            "method": method,
            # The logged value is always one of these constants, never the request's bytes.
            "path": next((p for p in (EVENTS_PATH, HEALTH_PATH) if p == path), "other"),
            "status": "-",
            "key": "-",
            "events": "-",
            "inserted": "-",
            "duplicates": "-",
            "rejected": "-",
            "reason": "-",
            "start": time.monotonic(),
            "logged": False,
        }

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        """One structured line per request. The stdlib format/args are not
        used: they carry the raw request line, which is caller-controlled."""
        entry = getattr(self, "_log", None)
        if entry is None:
            logger.info("event=protocol_error")
            return
        if entry["logged"]:
            return
        entry["logged"] = True
        logger.info(
            "method=%s path=%s status=%s key=%s events=%s inserted=%s "
            "duplicates=%s rejected=%s reason=%s duration_ms=%d",
            entry["method"], entry["path"], entry["status"], entry["key"],
            entry["events"], entry["inserted"], entry["duplicates"],
            entry["rejected"], entry["reason"],
            int((time.monotonic() - entry["start"]) * 1000))

    def log_request(self, code="-", size="-") -> None:
        """Suppressed; log_message is called once per request instead."""

    def log_error(self, format: str, *args) -> None:  # noqa: A002
        logger.info("event=protocol_error")

    # -- responses --------------------------------------------------------
    def _send(self, status: int, payload: dict,
              headers: Optional[dict] = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._log["status"] = status
        # Log before the response leaves, so the line exists by the time the
        # client sees the status.
        self.log_message("%s", "request")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _dispatch(self, method: str, handler) -> None:
        self._reset_log(method)
        try:
            handler()
        finally:
            # Paths that end without a response (stalled body) log here.
            self.log_message("%s", "request")

    def _route_error(self, allowed_path: bool) -> None:
        if allowed_path:
            self._send(405, {"error": "method not allowed"})
        else:
            self._send(404, {"error": "not found"})

    def _known_path(self) -> bool:
        return self._log["path"] in (EVENTS_PATH, HEALTH_PATH)

    # -- verbs ------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        def go():
            if self._log["path"] == HEALTH_PATH:
                self._send(200, health_payload())
            else:
                self._route_error(self._known_path())
        self._dispatch("GET", go)

    def do_POST(self) -> None:  # noqa: N802
        def go():
            if self._log["path"] == EVENTS_PATH:
                self._post_events()
            else:
                self._route_error(self._known_path())
        self._dispatch("POST", go)

    def do_OPTIONS(self) -> None:  # noqa: N802
        # L-5: no CORS preflight support, ever.
        self._dispatch("OPTIONS",
                       lambda: self._send(405, {"error": "method not allowed"}))

    def _other_method(self, method: str) -> None:
        self._dispatch(method, lambda: self._route_error(self._known_path()))

    def do_PUT(self) -> None:  # noqa: N802
        self._other_method("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._other_method("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._other_method("DELETE")

    def do_HEAD(self) -> None:  # noqa: N802
        self._other_method("HEAD")

    # -- POST /v1/audit/events (E-2 order) --------------------------------
    def _post_events(self) -> None:
        inflight = _INFLIGHT
        if not inflight.acquire(blocking=False):
            self._log["reason"] = "busy"
            self._send(503, {"error": "busy"}, {"Retry-After": "1"})
            return
        try:
            self._post_events_inner()
        except Exception as exc:  # noqa: BLE001 - never drop the socket unanswered
            # Type only: the message may carry request data (L-3).
            logger.error("ingest handler error: %s", type(exc).__name__)
            self._log["reason"] = "internal_error"
            if self._log["status"] == "-":
                self._send(500, {"error": "internal error"})
            else:
                # A response was already started; it cannot be replaced.
                self.close_connection = True
        finally:
            inflight.release()

    def _post_events_inner(self) -> None:
        key_id = self.headers.get("X-Audit-Key-Id")
        known = key_id in SOURCE_POLICY
        if known:
            # The configured id it equals, never the header's own bytes.
            self._log["key"] = next(k for k in SOURCE_POLICY if k == key_id)
        elif key_id is not None:
            self._log["key"] = "unknown"

        if not _USABLE_KEYS or (known and key_id not in _USABLE_KEYS):
            self._log["reason"] = "key_unusable"
            error = ("ingest disabled for this key" if known
                     else "ingest disabled")
            self._send(503, {"error": error})
            return

        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            self._send(411, {"error": "length required"})
            return
        if (len(lengths) != 1 or not _CL_RE.fullmatch(lengths[0])
                or self.headers.get("Transfer-Encoding") is not None):
            self._send(400, {"error": "invalid content-length"})
            return
        length = int(lengths[0])
        if length > MAX_BODY:
            self._send(413, {"error": "body too large"})
            return

        try:
            body = self.rfile.read(length)
        except OSError:  # includes the 10 s socket timeout
            body = None
        if body is None or len(body) != length:
            # Slow or truncated body: drop the connection without a write.
            self._log["reason"] = "body_timeout"
            self.close_connection = True
            return

        if not known or key_id not in _USABLE_KEYS:
            self._unauthorized("unknown_key")
            return
        ok, reason = _verify(body, self.headers.get("X-Audit-Timestamp"),
                             self.headers.get("X-Audit-Signature"),
                             _USABLE_KEYS[key_id], int(time.time()))
        if not ok:
            self._unauthorized(reason)
            return

        wait = _take(_REQUEST_BUCKETS, key_id, 1)
        if wait > 0:
            self._log["reason"] = "rate_limited"
            self._send(429, {"error": "rate_limited"},
                       {"Retry-After": _retry_after(wait)})
            return

        try:
            payload = json.loads(body.decode("utf-8"),
                                 parse_constant=_reject_constant)
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._send(400, {"error": "invalid json"})
            return

        events = payload.get("events") if isinstance(payload, dict) else None
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
            self._send(422, {"error": "invalid envelope"})
            return
        self._log["events"] = len(events)

        wait = _take(_EVENT_BUCKETS, key_id, len(events))
        if wait > 0:
            self._log["reason"] = "event_rate_limited"
            self._send(429, {"error": "rate_limited"},
                       {"Retry-After": _retry_after(wait)})
            return

        try:
            free = shutil.disk_usage(_state_dir()).free
        except OSError:
            self._store_unavailable("disk_check_failed")
            return
        if free < _LIMITS["min_free_bytes"]:
            self._log["reason"] = "low_disk"
            self._send(503, {"error": "low_disk"}, {"Retry-After": "60"})
            return

        try:
            with _WRITE_LOCK:
                results = _get_bus().ingest_external(
                    events, key_id, SOURCE_POLICY[key_id]["prefix"],
                    service_token=_SERVICE_TOKEN)
        except AuditStoreUnavailable:
            self._store_unavailable("store_unavailable")
            return
        except AuditAccessDenied:
            self._store_unavailable("access_denied")
            return

        _mark_ingest()
        counts = {"inserted": 0, "duplicate": 0, "rejected": 0}
        for result in results:
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        self._log.update(inserted=counts["inserted"],
                         duplicates=counts["duplicate"],
                         rejected=counts["rejected"])
        self._send(200, {
            "accepted": len(events),
            "inserted": counts["inserted"],
            "duplicates": counts["duplicate"],
            "rejected": counts["rejected"],
            "results": results,
        })

    def _unauthorized(self, reason: str) -> None:
        self._log["reason"] = reason
        self._send(401, {"error": "unauthorized"})

    def _store_unavailable(self, reason: str) -> None:
        self._log["reason"] = reason
        self._send(503, {"error": "audit store unavailable"},
                   {"Retry-After": "5"})


def _mark_ingest() -> None:
    global _LAST_INGEST_AT
    with _STATE_LOCK:
        _LAST_INGEST_AT = datetime.now(timezone.utc).isoformat()


class IngestServer(ThreadingHTTPServer):
    daemon_threads = True
    # socketserver's default listen backlog is 5; a burst of concurrent
    # producer connections beyond that is reset by the kernel before the
    # concurrency cap can answer 503 busy.
    request_queue_size = 64

    def handle_error(self, request, client_address) -> None:
        # Never print tracebacks (they may hold request data); log the type.
        exc = sys.exc_info()[1]
        logger.error("handler error: %s", type(exc).__name__)


def make_server(host: str, port: int) -> IngestServer:
    return IngestServer((host, port), IngestHandler)


def _setup_logging() -> None:
    root = logging.getLogger("governance")
    root.setLevel(logging.INFO)
    _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.RotatingFileHandler(
        _LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=3)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(handler)


def run(host: Optional[str] = None, port: Optional[int] = None) -> None:
    _setup_logging()
    host = _bind_host(host)
    port = _bind_port(port)
    _get_bus()
    configure(os.environ)
    try:
        server = make_server(host, port)
    except OSError as exc:
        logger.error("bind failed on %s:%d: %s", host, port,
                     exc.strerror or type(exc).__name__)
        sys.exit(1)
    logger.info("audit-ingest listening on %s:%d; usable keys: %s",
                host, server.server_address[1],
                ",".join(sorted(_USABLE_KEYS)) or "none")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
