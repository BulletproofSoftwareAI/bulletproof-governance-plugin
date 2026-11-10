"""`SecurityQdrantClient.search_vectors` against a real qdrant-client (0.3.5).

Through 0.3.4 the wrapper called `QdrantClient.search`, a method the locked qdrant-client
(1.18.0, and 1.20.0) does not have, so every call raised AttributeError. The three unit
suites that cover the callers replace the whole wrapper with a MagicMock, so nothing
noticed. These tests run the wrapper on the real client in its local in-memory mode
(`QdrantClient(":memory:")`): no server, no socket.
"""
import uuid

import pytest
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams

from governance.lib.security.qdrant_client import SecurityQdrantClient

COLLECTION = "knowledge_anchors"


def _id(n: int) -> str:
    return str(uuid.UUID(int=n))


@pytest.fixture
def wrapper():
    c = SecurityQdrantClient(url="http://127.0.0.1:9")
    c._client = QdrantClient(":memory:")
    c.client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=4, distance=Distance.COSINE),
    )
    # `available` probes the client it is given; nothing is forced.
    assert c.available is True
    c.upsert_point(COLLECTION, _id(1), [1.0, 0.0, 0.0, 0.0],
                   {"agent_id": "a", "is_negative_anchor": False})
    c.upsert_point(COLLECTION, _id(2), [0.9, 0.1, 0.0, 0.0],
                   {"agent_id": "b", "is_negative_anchor": True})
    c.upsert_point(COLLECTION, _id(3), [0.0, 1.0, 0.0, 0.0],
                   {"agent_id": "a", "is_negative_anchor": True})
    yield c
    c.client.close()


def test_the_locked_client_has_query_points():
    """The method the wrapper calls exists on the client the lock installs."""
    assert callable(getattr(QdrantClient, "query_points", None))


def test_search_returns_nearest_first_with_id_score_payload(wrapper):
    hits = wrapper.search_vectors(COLLECTION, [1.0, 0.0, 0.0, 0.0], limit=3)
    assert [h["id"] for h in hits] == [_id(1), _id(2), _id(3)]
    assert all(set(h) == {"id", "score", "payload"} for h in hits)
    assert all(isinstance(h["id"], str) and isinstance(h["score"], float) for h in hits)
    assert hits[0]["score"] == pytest.approx(1.0)
    assert hits[0]["score"] > hits[1]["score"] > hits[2]["score"]
    assert hits[2]["score"] == pytest.approx(0.0, abs=1e-6)
    assert hits[0]["payload"] == {"agent_id": "a", "is_negative_anchor": False}


def test_limit_is_applied(wrapper):
    hits = wrapper.search_vectors(COLLECTION, [1.0, 0.0, 0.0, 0.0], limit=1)
    assert [h["id"] for h in hits] == [_id(1)]


def test_filter_conditions_restrict_the_result(wrapper):
    """memory_integrity filters by agent_id and by the boolean is_negative_anchor."""
    q = [1.0, 0.0, 0.0, 0.0]
    by_agent = wrapper.search_vectors(COLLECTION, q, filter_conditions={"agent_id": "a"})
    assert [h["id"] for h in by_agent] == [_id(1), _id(3)]
    negative = wrapper.search_vectors(COLLECTION, q, filter_conditions={"is_negative_anchor": True})
    assert [h["id"] for h in negative] == [_id(2), _id(3)]
    both = wrapper.search_vectors(
        COLLECTION, q, filter_conditions={"agent_id": "b", "is_negative_anchor": True})
    assert [h["id"] for h in both] == [_id(2)]
    assert wrapper.search_vectors(COLLECTION, q, filter_conditions={"agent_id": "nobody"}) == []


def test_unavailable_qdrant_still_returns_empty():
    """The degrade path is unchanged: an unreachable Qdrant gives [] and no exception."""
    c = SecurityQdrantClient(url="http://127.0.0.1:9")
    c._available = False
    assert c.search_vectors(COLLECTION, [1.0, 0.0, 0.0, 0.0]) == []


def test_memory_integrity_semantic_stages_run_on_the_real_client(wrapper):
    """The caller that had no try/except: stages 2 to 4 of the memory pipeline. With one
    anchor near the entry they pass, and with only a far anchor stage 2 quarantines."""
    from unittest.mock import MagicMock
    from governance.lib.security.memory_integrity import MemoryEntry, MemoryIntegrityVerifier
    from governance.lib.security.security_config import SecurityConfig

    v = MemoryIntegrityVerifier(wrapper, MagicMock(), SecurityConfig())
    near = MemoryEntry(id=_id(10), content="x", metadata={"agent_id": "b"},
                       embedding=[0.9, 0.1, 0.0, 0.0])
    assert v._check_semantic_consistency(near).passed is True
    far = MemoryEntry(id=_id(11), content="x", metadata={"agent_id": "b"},
                      embedding=[0.0, 0.0, 0.0, 1.0])
    stage = v._check_semantic_consistency(far)
    assert (stage.passed, stage.action) == (False, "quarantine")
    # Stage 3 reads the boolean filter; point 2 is a negative anchor at similarity 1.0.
    fact = v._verify_facts(near)
    assert fact.passed is False and _id(2) in fact.reason
    assert v._score_anomaly(near).passed is True  # fewer than 3 anchors for agent b
