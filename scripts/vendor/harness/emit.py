"""Fire-and-forget event emitter for the local event-router.

Contract, in order of precedence:
  1. NEVER raise. Callers run in hooks that fire on every tool call; a propagated
     exception here would break a tool call or a gate decision.
  2. NEVER block. Hard timeout, no retries, response discarded unread.
  3. ALWAYS return None.

Everything else -- including whether the event was actually accepted -- is
subordinate to those three. This module deliberately has no success signal.

BODY SHAPE (verified 2026-08-21 against GET /openapi.json, schema `IncomingEvent`):
    required: category (str), type (str), source (str)
    optional: payload (obj), timestamp (str|null), correlation_id (str|null)
`source` being required is what made an earlier probe return HTTP 422; a body of
just {category, type, payload} is rejected. Do not drop `source`.
"""
from __future__ import annotations

import json
import os
import urllib.request
from datetime import datetime, timezone

BASE_URL = "http://127.0.0.1:8085"
TIMEOUT_SEC = 0.5  # tighter than hook-dispatch's 1.5s; this runs in addition to it
DEFAULT_SOURCE = "harness"


def emit(
    category: str,
    type_: str,
    payload: dict | None = None,
    base_url: str = BASE_URL,
    source: str = DEFAULT_SOURCE,
    correlation_id: str | None = None,
) -> None:
    """POST one event to the router. Swallows every failure by design.

    correlation_id is the Claude Code session_id -- passing it lets the report join
    an emitted event back to the session that produced it.
    """
    try:
        body = json.dumps({
            "category": category,
            "type": type_,
            "payload": payload or {},
            "source": source,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "correlation_id": correlation_id or os.environ.get("CLAUDE_SESSION_ID"),
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{base_url}/events",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        # json.dumps is INSIDE the try on purpose: a caller passing a non-serializable
        # payload must not raise out of a telemetry call.
        urllib.request.urlopen(req, timeout=TIMEOUT_SEC).close()
    except Exception:
        pass  # deliberate: telemetry must never break a tool call
    return None
