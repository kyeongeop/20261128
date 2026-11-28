import pytest

from app.store import EventStore

SEED_EVENTS = [
    dict(ts="2026-11-28T10:00:01Z", host="web-1", service="gateway",
         level="info", type="request", message="GET /checkout",
         trace_id="t-1", duration_ms=12.0, tags=[]),
    dict(ts="2026-11-28T10:00:02Z", host="web-1", service="auth",
         level="error", type="auth", message="token expired for user 42",
         trace_id="t-1", duration_ms=3.0, tags=["evidence"]),
    dict(ts="2026-11-28T10:00:05Z", host="db-1", service="postgres",
         level="error", type="db", message="db timeout after 3000ms",
         trace_id="t-1", duration_ms=3000.0, tags=["evidence", "root-cause"]),
    dict(ts="2026-11-28T10:00:09Z", host="web-1", service="gateway",
         level="warn", type="request", message="GET /checkout retried",
         trace_id="t-1", duration_ms=40.0, tags=[]),
    dict(ts="2026-11-28T11:30:00Z", host="web-2", service="gateway",
         level="info", type="request", message="GET /health",
         trace_id="t-2", duration_ms=2.0, tags=[]),
    dict(ts="2026-11-28T12:00:00Z", host="db-1", service="postgres",
         level="info", type="checkpoint", message="checkpoint complete",
         trace_id="", duration_ms=None, tags=["routine"]),
]


@pytest.fixture()
def store():
    event_store = EventStore(":memory:")
    for event in SEED_EVENTS:
        event_store.add_event(**event)
    yield event_store
    event_store.close()
