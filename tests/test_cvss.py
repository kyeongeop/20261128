import pytest

from app.cvss import base_score, parse_vector, severity_from_score
from app.models import Severity


@pytest.mark.parametrize(
    "vector,expected",
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", 7.1),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
    ],
)
def test_base_score_matches_known_vectors(vector, expected):
    assert base_score(vector) == expected


def test_parse_vector_rejects_incomplete_vector():
    with pytest.raises(ValueError):
        parse_vector("CVSS:3.1/AV:N/AC:L")


@pytest.mark.parametrize(
    "score,severity",
    [
        (0.0, Severity.NONE),
        (3.9, Severity.LOW),
        (4.0, Severity.MEDIUM),
        (6.9, Severity.MEDIUM),
        (7.0, Severity.HIGH),
        (8.9, Severity.HIGH),
        (9.0, Severity.CRITICAL),
        (10.0, Severity.CRITICAL),
    ],
)
def test_severity_rating_buckets(score, severity):
    assert severity_from_score(score) is severity
