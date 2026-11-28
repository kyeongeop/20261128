"""数据库操作。所有函数接收一个 Session，由路由层管理事务。"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import (
    STANCE_REFUTE,
    STANCE_SUPPORT,
    STANCE_UNKNOWN,
    Assessment,
    Event,
    Hypothesis,
)
from .schemas import (
    AssessmentUpsert,
    EventCreate,
    EventUpdate,
    HypothesisCreate,
    HypothesisUpdate,
)


# ---------- 事件（原始证据，独立于任何假设） ----------


def create_event(db: Session, payload: EventCreate) -> Event:
    event = Event(
        title=payload.title,
        description=payload.description,
        source=payload.source,
        occurred_at=payload.occurred_at,
    )
    db.add(event)
    db.flush()
    return event


def get_event(db: Session, event_id: int) -> Event | None:
    return db.get(Event, event_id)


def list_events(db: Session) -> list[Event]:
    return list(db.scalars(select(Event).order_by(Event.occurred_at, Event.id)))


def update_event(db: Session, event: Event, payload: EventUpdate) -> Event:
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(event, field, value)
    db.flush()
    return event


def delete_event(db: Session, event: Event) -> None:
    db.delete(event)
    db.flush()


# ---------- 假设 ----------


def create_hypothesis(db: Session, payload: HypothesisCreate) -> Hypothesis:
    hypothesis = Hypothesis(title=payload.title, description=payload.description)
    db.add(hypothesis)
    db.flush()
    return hypothesis


def get_hypothesis(db: Session, hypothesis_id: int) -> Hypothesis | None:
    return db.get(Hypothesis, hypothesis_id)


def list_hypotheses(db: Session) -> list[Hypothesis]:
    return list(
        db.scalars(select(Hypothesis).order_by(Hypothesis.created_at, Hypothesis.id))
    )


def update_hypothesis(
    db: Session, hypothesis: Hypothesis, payload: HypothesisUpdate
) -> Hypothesis:
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(hypothesis, field, value)
    db.flush()
    return hypothesis


def delete_hypothesis(db: Session, hypothesis: Hypothesis) -> None:
    db.delete(hypothesis)
    db.flush()


# ---------- 假设对事件的判断 ----------


def list_assessments(db: Session, hypothesis_id: int) -> list[Assessment]:
    return list(
        db.scalars(
            select(Assessment)
            .where(Assessment.hypothesis_id == hypothesis_id)
            .order_by(Assessment.id)
        )
    )


def get_assessment(
    db: Session, hypothesis_id: int, event_id: int
) -> Assessment | None:
    return db.scalar(
        select(Assessment).where(
            Assessment.hypothesis_id == hypothesis_id,
            Assessment.event_id == event_id,
        )
    )


def upsert_assessment(
    db: Session, hypothesis_id: int, payload: AssessmentUpsert
) -> Assessment:
    """同一 (假设, 事件) 只保留一条判断；重复提交即更新立场与理由。"""
    assessment = get_assessment(db, hypothesis_id, payload.event_id)
    if assessment is None:
        assessment = Assessment(
            hypothesis_id=hypothesis_id,
            event_id=payload.event_id,
            stance=payload.stance.value,
            reason=payload.reason.strip(),
        )
        db.add(assessment)
    else:
        assessment.stance = payload.stance.value
        assessment.reason = payload.reason.strip()
    db.flush()
    return assessment


def delete_assessment(db: Session, assessment: Assessment) -> None:
    db.delete(assessment)
    db.flush()


def stance_counts(db: Session, hypothesis_id: int) -> dict[str, int]:
    rows = db.execute(
        select(Assessment.stance, func.count(Assessment.id))
        .where(Assessment.hypothesis_id == hypothesis_id)
        .group_by(Assessment.stance)
    ).all()
    counts = {STANCE_SUPPORT: 0, STANCE_REFUTE: 0, STANCE_UNKNOWN: 0}
    for stance, count in rows:
        counts[stance] = count
    total_events = db.scalar(select(func.count(Event.id))) or 0
    assessed = sum(counts.values())
    counts["unassessed"] = total_events - assessed
    return counts
