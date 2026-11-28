"""数据库层约束测试，绕过 API 验证保证落库规则可靠。"""

from datetime import datetime, timezone

import pytest
from sqlalchemy.exc import IntegrityError

from app.models import Assessment, Event, Hypothesis


def _event_and_hypothesis(db_session):
    event = Event(
        title="E",
        description="",
        source="",
        occurred_at=datetime(2026, 11, 20, 2, 10, tzinfo=timezone.utc).replace(
            tzinfo=None
        ),
    )
    hypothesis = Hypothesis(title="H", description="")
    db_session.add_all([event, hypothesis])
    db_session.flush()
    return event, hypothesis


def test_blank_reason_rejected_at_database_level(db_session):
    event, hypothesis = _event_and_hypothesis(db_session)
    db_session.add(
        Assessment(
            hypothesis_id=hypothesis.id,
            event_id=event.id,
            stance="support",
            reason="   ",
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_invalid_stance_rejected_at_database_level(db_session):
    event, hypothesis = _event_and_hypothesis(db_session)
    db_session.add(
        Assessment(
            hypothesis_id=hypothesis.id,
            event_id=event.id,
            stance="maybe",
            reason="理由",
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_duplicate_assessment_rejected_at_database_level(db_session):
    event, hypothesis = _event_and_hypothesis(db_session)
    for _ in range(2):
        db_session.add(
            Assessment(
                hypothesis_id=hypothesis.id,
                event_id=event.id,
                stance="support",
                reason="理由",
            )
        )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_hypothesis_delete_cascades_assessments(db_session):
    event, hypothesis = _event_and_hypothesis(db_session)
    db_session.add(
        Assessment(
            hypothesis_id=hypothesis.id,
            event_id=event.id,
            stance="support",
            reason="理由",
        )
    )
    db_session.flush()
    db_session.delete(hypothesis)
    db_session.flush()

    remaining = db_session.query(Assessment).count()
    assert remaining == 0
    assert db_session.query(Event).count() == 1
