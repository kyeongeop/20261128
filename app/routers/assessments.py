"""/hypotheses/{id}/assessments：对事件标注支持、反驳或未知并填写理由。"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import crud
from ..database import get_db
from ..schemas import AssessmentOut, AssessmentUpsert

router = APIRouter(
    prefix="/hypotheses/{hypothesis_id}/assessments", tags=["assessments"]
)


@router.get("", response_model=list[AssessmentOut])
def list_assessments(
    hypothesis_id: int, db: Session = Depends(get_db)
) -> list[AssessmentOut]:
    if crud.get_hypothesis(db, hypothesis_id) is None:
        _not_found()
    return [
        AssessmentOut.model_validate(assessment)
        for assessment in crud.list_assessments(db, hypothesis_id)
    ]


@router.put("", response_model=AssessmentOut)
def upsert_assessment(
    hypothesis_id: int,
    payload: AssessmentUpsert,
    db: Session = Depends(get_db),
) -> AssessmentOut:
    """新增或更新某假设对某事件的判断（同一事件在同一假设下仅一条）。"""
    if crud.get_hypothesis(db, hypothesis_id) is None:
        _not_found("假设不存在")
    if crud.get_event(db, payload.event_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "事件不存在")
    try:
        assessment = crud.upsert_assessment(db, hypothesis_id, payload)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "判断已存在或数据不合法")
    db.refresh(assessment)
    return AssessmentOut.model_validate(assessment)


@router.get("/events/{event_id}", response_model=AssessmentOut)
def get_assessment(
    hypothesis_id: int, event_id: int, db: Session = Depends(get_db)
) -> AssessmentOut:
    assessment = crud.get_assessment(db, hypothesis_id, event_id)
    if assessment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "该事件在此假设下尚无判断")
    return AssessmentOut.model_validate(assessment)


@router.delete("/events/{event_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_assessment(
    hypothesis_id: int, event_id: int, db: Session = Depends(get_db)
) -> None:
    assessment = crud.get_assessment(db, hypothesis_id, event_id)
    if assessment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "该事件在此假设下尚无判断")
    crud.delete_assessment(db, assessment)
    db.commit()
def _not_found(message: str = "假设不存在") -> None:
    raise HTTPException(status.HTTP_404_NOT_FOUND, message)
