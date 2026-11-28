from app.redaction.paths import path_matches_glob


def test_literal_and_single_wildcard() -> None:
    path = ("events", 0, "actor")
    assert path_matches_glob(path, "events.*.actor")
    assert not path_matches_glob(path, "events.*.host")


def test_double_wildcard_spans_multiple_segments() -> None:
    path = ("a", "b", "c", "api_key")
    assert path_matches_glob(path, "**.api_key")
    assert path_matches_glob(("api_key",), "**.api_key")
    assert path_matches_glob(path, "a.**.c.*")


def test_index_segments_match_numeric_wildcard() -> None:
    assert path_matches_glob(("events", 3, "host"), "events.*.host")
    assert not path_matches_glob(("events", 3), "events.*.host")
