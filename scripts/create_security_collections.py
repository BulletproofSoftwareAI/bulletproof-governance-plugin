#!/usr/bin/env python3
"""
Create the 9 Qdrant collections required by WI-11 (Security Memory Isolation).

Collections use nomic-embed-text dimension (768) with cosine distance.
Connects to Qdrant at QDRANT_URL (default http://localhost:6333, Qdrant's REST port).
The API key comes from QDRANT_API_KEY in the environment, else from the env file named by
BPM_ENV_FILE (default ~/.bulletproof-memory/.env).
"""

import os
import re
import sys
from pathlib import Path

try:
    from qdrant_client import QdrantClient
    from qdrant_client.models import Distance, VectorParams
except ImportError:
    print("ERROR: qdrant-client not installed. Run: pip install qdrant-client")
    sys.exit(1)


COLLECTIONS = [
    "agent_behavioral_baselines",
    "agent_identity_sessions",
    "memory_quarantine",
    "memory_rejected",
    "knowledge_anchors",
    "injection_signatures",
    "coordination_scores",
    "guardian_audit_log",
    "forensic_events",
]

VECTOR_SIZE = 768  # nomic-embed-text dimension
DISTANCE = Distance.COSINE

# Environment variable name for Qdrant authentication
_QDRANT_KEY_VAR = "QDRANT_" + "API_KEY"


def _env_file_path() -> Path:
    """BPM_ENV_FILE, default ~/.bulletproof-memory/.env (docs/CONFIGURATION.md)."""
    raw = os.environ.get("BPM_ENV_FILE") or str(Path.home() / ".bulletproof-memory" / ".env")
    return Path(raw).expanduser()


def load_credentials_from_env_file() -> str:
    """Load the Qdrant key from the env file named by BPM_ENV_FILE."""
    env_path = _env_file_path()
    if not env_path.exists():
        print(f"ERROR: {env_path} not found")
        sys.exit(1)

    for line in env_path.read_text().splitlines():
        line = line.strip()
        if line.startswith(_QDRANT_KEY_VAR + "=") and not line.startswith("#"):
            return line.split("=", 1)[1].strip()

    print(f"ERROR: {_QDRANT_KEY_VAR} not found in {env_path}")
    sys.exit(1)


# A URL whose authority holds user:password@ is never used: urllib/httpx hand the userinfo
# to a proxy named by http_proxy / https_proxy, and some such URLs raise with the password
# in the exception text. A URL is read twice, and it is refused when either reading finds
# userinfo:
# - The raw reading splits the URL as urllib and httpx do: after leading C0/space, the
#   scheme and its slashes, the authority runs to the first '/', '?' or '#'. Its userinfo
#   runs to the LAST delimiter in it: '@', or a percent-encoded '@' (%40, and the UTF-8 of
#   U+FF20 / U+FE6B, any case). An '@' in a path, query or fragment is not userinfo.
#   When what is left is not host[:port] (a password holding '/', '?' or '#' cut it
#   short, or it holds a control character or space, which urllib drops before it splits)
#   and a delimiter follows, the userinfo runs on to the last delimiter before the next
#   '/', '?' or '#' (fail closed).
# - The NFKC reading does the same on the NFKC form of the URL, where a compatibility
#   character can become '@', '/', '?', '#' or ':'.
# A raw authority that holds any non-ASCII character is refused outright (write an IDN
# host in punycode, xn--...): urllib raises with such a netloc in its message, and httpx
# reads it unlike its NFKC form. A refused URL that holds a non-ASCII character is shown
# as its scheme part only, since the two readings can cut it in different places. A
# double-encoded %2540 is not a delimiter: no parser decodes it in the authority.
_USERINFO_AT_RE = re.compile(r"@|%40|%EF%BC%A0|%EF%B9%AB", re.IGNORECASE)
_URL_PREFIX_RE = re.compile(r"[\x00-\x20]*(?:[A-Za-z][A-Za-z0-9+.\-]*:(?=[/\\]))?[/\\]*")
_AUTHORITY_END_RE = re.compile(r"[/?#]")
_HOST_PORT_RE = re.compile(r"(?:\[[^\]\x00-\x20\x7f]*\]|[^:@\[\]\x00-\x20\x7f]*)(?::[0-9]*)?")


def _authority_end(body, start):
    m = _AUTHORITY_END_RE.search(body, start)
    return m.start() if m else len(body)


def _split_reading(text):
    """(prefix, userinfo, rest) of one reading of a URL; userinfo is "" when its authority
    holds none. prefix is leading C0/space, a scheme only when a '/' or '\\' follows its
    ':' (so "u:pw@host" is all authority), and the slashes."""
    prefix = _URL_PREFIX_RE.match(text).group()
    body = text[len(prefix):]
    last, cut, end = None, 0, _authority_end(body, 0)
    while True:
        for last in _USERINFO_AT_RE.finditer(body, cut, end):
            pass
        cut = last.end() if last else 0
        end = _authority_end(body, cut)
        if _HOST_PORT_RE.fullmatch(body, cut, end):
            break
        nxt = _USERINFO_AT_RE.search(body, end)
        if nxt is None:
            break
        cut, end = nxt.start(), _authority_end(body, nxt.end())
    if last is None:
        return prefix, "", body
    return prefix, body[:last.start()], body[last.end():]


def _split_userinfo(url):
    """(prefix, userinfo, rest) of url for the refusal and for messages (see the comment
    above): userinfo is "" only when neither reading finds userinfo and the raw authority
    is ASCII. A URL that is all ASCII reads the same both ways."""
    import unicodedata
    raw = str(url)
    prefix, userinfo, rest = _split_reading(raw)
    if raw.isascii():
        return prefix, userinfo, rest
    body = raw[len(prefix):]
    if (userinfo or not body[:_authority_end(body, 0)].isascii()
            or _split_reading(unicodedata.normalize("NFKC", raw))[1]):
        return prefix, body, "<withheld: a refused URL that holds a non-ASCII character>"
    return prefix, "", body


def _redact_url(url):
    prefix, _userinfo, rest = _split_userinfo(url)
    return prefix + rest


def main():
    credential = os.environ.get(_QDRANT_KEY_VAR) or load_credentials_from_env_file()
    url = os.environ.get("QDRANT_URL", "http://localhost:6333")
    if _split_userinfo(url)[1]:
        print(f"ERROR: QDRANT_URL {_redact_url(url)} refused: it holds a user:password@ part (or a non-ASCII character in its authority), and "
              f"credentials are never sent in a URL (nothing was sent). Put the key in {_QDRANT_KEY_VAR}.")
        sys.exit(1)
    client = QdrantClient(url=url, api_key=credential)

    # Verify connectivity
    try:
        existing = {c.name for c in client.get_collections().collections}
    except Exception as e:
        print(f"ERROR: Cannot connect to Qdrant at {_redact_url(url)}: {type(e).__name__}")
        sys.exit(1)

    created = 0
    skipped = 0

    for name in COLLECTIONS:
        if name in existing:
            print(f"  SKIP  {name} (already exists)")
            skipped += 1
            continue

        client.create_collection(
            collection_name=name,
            vectors_config=VectorParams(size=VECTOR_SIZE, distance=DISTANCE),
        )
        print(f"  CREATE  {name}")
        created += 1

    print(f"\nDone: {created} created, {skipped} skipped (already existed)")


if __name__ == "__main__":
    main()
