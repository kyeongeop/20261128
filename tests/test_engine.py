from app import engine


def messages(result):
    return [[event["message"] for event in chain] for chain in result.chains]


def test_field_filter(store):
    result = engine.execute(store, "host:web-1 AND level:error")
    assert messages(result) == [["token expired for user 42"]]


def test_tag_filter(store):
    result = engine.execute(store, "tag:root-cause")
    assert messages(result) == [["db timeout after 3000ms"]]


def test_time_window(store):
    result = engine.execute(
        store, "window:2026-11-28T10:00:03Z..2026-11-28T11:00:00Z"
    )
    assert messages(result) == [
        ["db timeout after 3000ms"],
        ["GET /checkout retried"],
    ]


def test_message_contains_and_numeric(store):
    result = engine.execute(store, 'message~"DB Timeout" AND duration_ms>=1000')
    assert messages(result) == [["db timeout after 3000ms"]]


def test_sequence_before_relation(store):
    result = engine.execute(
        store, "service:auth AND level:error -> service:postgres -> level:warn"
    )
    assert messages(result) == [
        ["token expired for user 42", "db timeout after 3000ms", "GET /checkout retried"]
    ]


def test_sequence_requires_strictly_later_events(store):
    # The only root-cause event is also the latest evidence event, so no
    # strictly-later evidence event can complete the chain.
    result = engine.execute(store, "tag:root-cause -> tag:evidence")
    assert messages(result) == []


def test_combined_query_with_window_and_tag(store):
    result = engine.execute(
        store,
        "tag:evidence AND window:2026-11-28T10:00:00Z..2026-11-28T10:00:03Z",
    )
    assert messages(result) == [["token expired for user 42"]]


def test_limit_truncates_results(store):
    result = engine.execute(store, "type:request", limit=2)
    assert result.matched == 2
    assert result.truncated is True
    result = engine.execute(store, "type:request", limit=3)
    assert result.matched == 3
    assert result.truncated is False


def test_limit_is_clamped_to_maximum(store):
    result = engine.execute(store, "host:web-1", limit=99999)
    assert result.limit == engine.MAX_LIMIT


def test_or_and_not(store):
    result = engine.execute(store, "host:db-1 AND NOT level:error")
    assert messages(result) == [["checkpoint complete"]]
