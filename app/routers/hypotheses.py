"""/hypotheses：假设卡片与假设下的证据时间线。"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from .. import crud
from ..database import get_db
from ..schemas import (
    AssessmentOut,
    EventOut,
    HypothesisCard,
    HypothesisCreate,
    HypothesisOut,
    HypothesisUpdate,
    StanceCount,
    TimelineEventOut,
)

router = APIRouter(prefix="/hypotheses", tags=["hypotheses"])


def _load_hypothesis_or_404(db: Session, hypothesis_id: int):
    hypothesis = crud.get_hypothesis(db, hypothesis_id)
    if hypothesis is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "假设不存在")
    return hypothesis


@router.post("", response_model=HypothesisOut, status_code=status.HTTP_201_CREATED)
def create_hypothesis(
    payload: HypothesisCreate, db: Session = Depends(get_db)
) -> HypothesisOut:
    hypothesis = crud.create_hypothesis(db, payload)
    db.commit()
    db.refresh(hypothesis)
    return HypothesisOut.model_validate(hypothesis)


@router.get("", response_model=list[HypothesisOut])
def list_hypotheses(db: Session = Depends(get_db)) -> list[HypothesisOut]:
    return [
        HypothesisOut.model_validate(hypothesis)
        for hypothesis in crud.list_hypotheses(db)
    ]


@router.get("/{hypothesis_id}", response_model=HypothesisOut)
def get_hypothesis(hypothesis_id: int, db: Session = Depends(get_db)) -> HypothesisOut:
    hypothesis = _load_hypothesis_or_404(db, hypothesis_id)
    return HypothesisOut.model_validate(hypothesis)


@router.patch("/{hypothesis_id}", response_model=HypothesisOut)
def update_hypothesis(
    hypothesis_id: int, payload: HypothesisUpdate, db: Session = Depends(get_db)
) -> HypothesisOut:
    hypothesis = _load_hypothesis_or_404(db, hypothesis_id)
    hypothesis = crud.update_hypothesis(db, hypothesis, payload)
    db.commit()
    db.refresh(hypothesis)
    return HypothesisOut.model_validate(hypothesis)


@router.delete("/{hypothesis_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_hypothesis(hypothesis_id: int, db: Session = Depends(get_db)) -> None:
    hypothesis = _load_hypothesis_or_404(db, hypothesis_id)
    crud.delete_hypothesis(db, hypothesis)
    db.commit()


@router.get("/{hypothesis_id}/card", response_model=HypothesisCard)
def get_hypothesis_card(
    hypothesis_id: int, db: Session = Depends(get_db)
) -> HypothesisCard:
    """假设卡片：原始事件时间线 + 该假设下每个事件的判断（可空）。

    判断独立于事件存储，因此这里的聚合只读，不会修改任何原始事件。
    """
    hypothesis = _load_hypothesis_or_404(db, hypothesis_id)
    assessments = {
        assessment.event_id: assessment
        for assessment in crud.list_assessments(db, hypothesis_id)
    }
    timeline = [
        TimelineEventOut(
            event=EventOut.model_validate(event),
            assessment=(
                AssessmentOut.model_validate(assessments[event.id])
                if event.id in assessments
                else None
            ),
        )
        for event in crud.list_events(db)
    ]
    return HypothesisCard(
        hypothesis=HypothesisOut.model_validate(hypothesis),
        counts=StanceCount(**crud.stance_counts(db, hypothesis_id)),
        timeline=timeline,
    )
